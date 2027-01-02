# Verified RFC 4180 Streaming CSV Pull Parser & Writer (`csv.pull`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RFC 4180 pull parser (`CsvReader`), quoted-field unescaper (`unescape_field`), and escaping writer (`CsvWriter`) written in Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`).

## Features & Contracts

- **Zero-allocation pull parser (`CsvReader`):**
  - Pulls `TOK_FIELD` (`1`), `TOK_RECORD_END` (`2`), and `TOK_EOF` (`0`) tokens over a complete in-memory input slice with zero-copy byte spans (`span_start`, `span_len`) and flags (`FLAG_QUOTED = 1`, `FLAG_HAS_ESCAPED_QUOTE = 2`).
  - 32-byte AVX2 (runtime-dispatched via `cpu_has("avx2")`) and portable 16-byte SIMD scanning for delimiters, quotes, and line breaks (`OPT_PORTABLE_SIMD = 2` forces the 16-byte path deterministically).
  - Configurable field delimiter (rejecting `"`, `\r`, `\n`), optional strict CRLF mode (`OPT_STRICT_CRLF = 1` rejecting bare `\n` with `ERR_BARE_LF`), sticky error states, and strict rejection if the underlying buffer mutates/grows unexpectedly past EOF (`ERR_INVALID_ARG`).
  - Note: a leading UTF-8 BOM (`EF BB BF`) is not stripped automatically; callers wishing to strip BOMs should slice `src + 3` before calling `rhn_csv_reader_next`.
- **Strict unescaper (`rhn_csv_unescape_field`):**
  - Converts RFC 4180 `""` escapes to `"` using SIMD quote scanning while rejecting lone unescaped `"`.
- **Atomic escaping writer (`CsvWriter` & `rhn_csv_escape_field`):**
  - SIMD quote-necessity scanning; quotes and doubles `"` when required by RFC 4180 and quotes an empty first field (`""`) so 1-column empty records round-trip unambiguously (matching Python `csv.writer`). Rejects 0-field `writer_end_record` calls with `ERR_INVALID_ARG` and checks capacity up front so `ERR_BUFFER_TOO_SMALL` leaves `CsvWriter.pos` unchanged.
  - Note: `CsvWriter` implements pure RFC 4180 escaping and does not alter spreadsheet formula prefixes (`=`, `+`, `-`, `@`).

## C ABI Status, Token & Option Codes

| Code | Constant | Meaning |
| ---: | --- | --- |
| `1` | `ERR_EOF` | End of CSV input reached (`TOK_EOF`). |
| `0` | `ERR_OK` | Token emitted or write succeeded. |
| `-1` | `ERR_UNCLOSED_QUOTE` | Quoted field reached EOF without closing `"`. |
| `-2` | `ERR_UNEXPECTED_QUOTE` | Quote inside unquoted field, trailing chars after closing `"`, or lone `"` in `unescape_field`. |
| `-3` | `ERR_BARE_CR` | Unquoted `\r` not followed by `\n`. |
| `-4` | `ERR_INVALID_ARG` | Invalid delimiter/options, uninitialized/corrupted state, 0-field `end_record`, or mutated buffer. |
| `-5` | `ERR_BUFFER_TOO_SMALL` | Caller output buffer `dst` too small (atomic on `CsvWriter`). |
| `-6` | `ERR_BARE_LF` | Unquoted `\n` without preceding `\r` under `OPT_STRICT_CRLF`. |

Tokens: `0 = TOK_EOF`, `1 = TOK_FIELD`, `2 = TOK_RECORD_END`.
Token flags: `1 = FLAG_QUOTED`, `2 = FLAG_HAS_ESCAPED_QUOTE`.
Reader options: `0 = OPT_DEFAULT`, `1 = OPT_STRICT_CRLF`, `2 = OPT_PORTABLE_SIMD`.

## Build & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
