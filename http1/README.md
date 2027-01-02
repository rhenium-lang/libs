# Verified Smuggling-Proof HTTP/1.1 Parser (`http1.parser`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RFC 9110 / RFC 9112 HTTP/1.1 streaming parser and chunked transfer-encoding decoder written in pure Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`, freestanding object file with zero external runtime dependencies).

## Features & Security Invariants

- **Request-Line & Status-Line:** Zero-copy `HttpSpan` parsing of `METHOD SP request-target SP HTTP/1.x CRLF` and `HTTP/1.x SP 3DIGIT [SP [reason]] CRLF` with byte-exact incremental `HTTP_INCOMPLETE` (`1`) vs fatal error (`< 0`) semantics.
- **Header Fields (Two Zero-Alloc Modes):**
  - Whole-head `rhn_http1_parse_request` / `rhn_http1_parse_response` populating a caller-owned `HttpHeader[]` array (returns `HTTP_ERR_TOO_MANY_HEADERS` rather than silently truncating).
  - O(1)-memory streaming `HttpHeaderCursor` (`rhn_http1_header_cursor_init_*` + `rhn_http1_next_header`) enforcing identical smuggling invariants.
- **Request/Response Smuggling Immunity:**
  - Enforces RFC 9112 §3.2 request-target forms (`origin-form`, `absolute-form`, `authority-form` exclusively for `CONNECT`, `asterisk-form` exclusively for `OPTIONS`), rejects fragments (`#`) and `@` SSRF targets, and rejects `Host` headers that conflict with an `absolute-form` / `CONNECT` authority.
  - Rejects bare `LF`, bare `CR`, `obs-fold` continuation lines, whitespace before `:`, non-`tchar` method/header-name bytes, NUL bytes, and disallowed control characters.
  - Rejects simultaneous `Transfer-Encoding` + `Content-Length` (`CL.TE` / `TE.CL`).
  - Rejects duplicate or conflicting `Content-Length` headers, non-digit values, and `u64` integer overflow.
  - Strict `Transfer-Encoding` validation (`TE.TE` defense): rejects empty values, unknown/obfuscated codings, duplicate `chunked`, codings after `chunked`, non-chunked TE on requests, and TE on **any** HTTP/1.0 message (request or response); exposes `has_other_te_coding` when non-`chunked` codings (e.g. `gzip`) are present.
  - Rejects duplicate `Host` headers, missing `Host` on HTTP/1.1 requests, userinfo/whitespace/path smuggling, malformed IPv6 literals, and invalid `%XX` escapes in `Host`, plus `CL`/`TE` framing headers on `1xx`/`204` responses.
- **Streaming Chunked Transfer-Encoding Decoder (`HttpChunkDecoder`):**
  - Incremental state machine invariant across arbitrary 1-byte input and 1-byte output buffer boundaries.
  - Enforces strict RFC 9112 §7.1.1 chunk-size 16-hex-digit & `u64` overflow rejection, cumulative per-body 8 KiB chunk-extension DoS budget (CVE-2023-39326 class defense), strict chunk-extension syntax (including quoted-strings and escaped pairs; rejects trailing whitespace before CRLF without `;`), strict data CRLF, 16 KiB trailer budget, forbidden framing header rejection in trailers (`Content-Length`, `Transfer-Encoding`, `Host`, `Trailer`), exact consumed-byte reporting (for trailing-garbage detection), and sticky error states.

## C ABI & Limits

- Maximum buffer slice length per call: **16 MiB** (`16,777,216` bytes).
- Cumulative chunk-extension budget per body: **8 KiB**; cumulative trailer budget: **16 KiB**; max chunk-size hex digits: **16**.
- Every `rhn_http1_*` export ships with a `<sym>_checked` `--checked-exports` C-boundary wrapper.

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
