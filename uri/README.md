# Verified Strict RFC 3986 URI, IPv4/IPv6 & Path Normalizer (`uri.rfc3986`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RFC 3986 URI / URI-reference parser, strict IPv4 and IPv6 parsers, RFC 3986 §5.2.4 `remove_dot_segments` path normalizer, and RFC 3986 §2.1 percent-encoding/decoding library written in Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`).

## Features & Contracts

- **Strict RFC 3986 URI & URI-reference parsers (`rhn_uri_parse`, `rhn_uri_parse_reference`):**
  - Zero-allocation `ParsedUri` returning exact byte spans (`scheme`, `userinfo`, `host`, `port`, `path`, `query`, `fragment`), presence flags (`has_scheme`, `has_authority`, `has_userinfo`, `has_port`, `has_port_num`, `has_query`, `has_fragment`), numeric `port_num` (`0..=65535`), and `host_kind` (`0=NONE`, `1=REG_NAME`, `2=IPV4`, `3=IPV6`, `4=IPVFUTURE`).
  - For `HOST_IPV6` and `HOST_IPVFUTURE`, `host` matches the exact RFC 3986 `IP-literal` span including `[` and `]` brackets.
  - Non-empty ports must fit TCP/UDP range `0..=65535` (values `> 65535` return `ERR_INVALID_PORT`); empty ports (`http://host:/`) are accepted per RFC 3986 (`has_port=1, has_port_num=0`).
  - Enforces strict RFC 3986 ASCII character sets, `%HH` hex escapes, and relative `path-noscheme` colon restrictions.
- **Strict IPv4 & IPv6 parsers (`rhn_uri_parse_ipv4`, `rhn_uri_parse_ipv6`):**
  - Atomic output: `out4` / `out16` is written only on `ERR_OK`.
  - IPv4 rejects leading zeros (no octal confusion), overflow `> 255`, and trailing bytes.
  - IPv6 enforces 1..4 hex digits per hextet, at most one `::` compressing at least one zero group (`left + right <= 7`), exact 8 groups without `::`, and trailing embedded strict IPv4 (`ls32`).
- **RFC 3986 §5.2.4 `remove_dot_segments` (`rhn_uri_remove_dot_segments`):**
  - Exact 5-rule path normalization into caller buffer `dst` without mutating `src`. Because intermediate output can hold a segment before `..` pops it, pass `dst.len >= src.len` to guarantee sufficient scratch capacity.
  - Security note: per RFC 3986 §5.2.4, inputs such as `/.//evil.com` normalize to `//evil.com`; when recomposing a URI with no authority, callers must guard against a leading `//` being re-parsed as an authority.
- **Percent-coding (`rhn_uri_percent_decode`, `rhn_uri_percent_encode`):**
  - Strict percent-decoding rejecting malformed `%` escapes and uppercase RFC 3986 unreserved percent-encoding.

## C ABI Status & Host-Kind Codes

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded. |
| `-1` | `ERR_EMPTY` | Empty input passed to strict `rhn_uri_parse`. |
| `-2` | `ERR_INVALID_SCHEME` | Missing or invalid RFC 3986 scheme. |
| `-3` | `ERR_INVALID_USERINFO` | Invalid character in `userinfo`. |
| `-4` | `ERR_INVALID_HOST` | Invalid `reg-name`, `IPv6address`, or `IPvFuture` literal. |
| `-5` | `ERR_INVALID_PORT` | Non-digit port character or port `> 65535`. |
| `-6` | `ERR_INVALID_PATH` | Invalid path character or `:` in first segment of `path-noscheme`. |
| `-7` | `ERR_INVALID_QUERY` | Invalid character in `query`. |
| `-8` | `ERR_INVALID_FRAGMENT` | Invalid character in `fragment`. |
| `-9` | `ERR_INVALID_PERCENT` | Truncated or non-hex `%` escape. |
| `-10` | `ERR_INVALID_IPV4` | Invalid strict RFC 3986 IPv4 address. |
| `-11` | `ERR_INVALID_IPV6` | Invalid strict RFC 3986 IPv6 address. |
| `-12` | `ERR_BUFFER_TOO_SMALL` | Caller output buffer `dst` too small. |
| `-13` | `ERR_INVALID_ARG` | Slice length exceeds 256 MiB or wrong `out4`/`out16` length. |

`host_kind`: `0 = HOST_NONE`, `1 = HOST_REG_NAME`, `2 = HOST_IPV4`, `3 = HOST_IPV6`, `4 = HOST_IPVFUTURE`.

## Build & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
