# Verified Streaming TOML v1.0.0 Pull Parser (`toml.pull`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation TOML v1.0.0 streaming pull parser, validator, value skipper, and string unescaper written in pure Rhenium, integrating `decimal.f64` for bit-exact IEEE-754 binary64 float decoding and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **1,787/1,787** elementary kernel-verified proof obligations, `domain_step=0`, `const=0`).

## Specification Coverage (TOML v1.0.0)

- **Document & table structure:** Comments (`# ...`), bare keys (`[A-Za-z0-9_-]+`), basic/literal quoted keys (including empty `""` / `''`; multiline `"""` / `'''` strictly rejected as keys), dotted keys (`a.b."c"`), standard table headers (`[a.b]`), array-of-tables headers (`[[a.b]]`, no internal spaces between `[[` or `]]`), single-line inline tables (`{ a = 1, b = 2 }`, rejecting trailing commas and newlines/comments between entries), and multiline arrays (`[1, 2, ]`, permitting trailing commas and comments).
- **All four string forms & unescaper:**
  - Basic strings (`"..."`) with strict TOML v1.0.0 escapes (`\b`, `\t`, `\n`, `\f`, `\r`, `\"`, `\\`, `\uXXXX`, `\UXXXXXXXX`, rejecting UTF-16 surrogates `U+D800..U+DFFF` and code points `> U+10FFFF`). Note: `\u0000` is a valid TOML v1.0.0 escape and decodes to a NUL byte (`0x00`), so C callers should track `out_len` rather than treating decoded output as NUL-terminated.
  - Multiline basic strings (`"""..."""`) with immediate opening-newline trim, up to 2 unescaped trailing quotes (`""""`, `"""""`; rejecting 6+ consecutive quotes), and line-ending backslash trimming (`\` + horizontal ws + LF/CRLF + subsequent ws/newlines).
  - Literal strings (`'...'`) and multiline literal strings (`'''...'''`) with zero escaping, immediate opening-newline trim, and up to 2 trailing quotes.
  - Caller-buffer unescaper `unescape_string` / `rhn_toml_unescape_string` (formally proved `out_len <= raw.len` and `out_len <= dst.len`; normalizes raw multiline CRLF to LF by default or preserves CRLF via `UNESCAPE_PRESERVE_CRLF`, while always decoding explicit `\r\n` escapes to `0x0D 0x0A`). Pass `ev.flags` directly as `str_flags` (string-kind bits are masked out; other `EV_FLAG_*` bits are ignored). When called standalone on multiline kinds (`EV_FLAG_STR_ML_*`), `raw` is expected to be an inner body span delimited by `pull_next` (it does not re-check 3+ unescaped quote runs). On error, `out_len` is set to `0`, though `dst` may hold partially written prefix bytes.
- **Numbers:** Signed 64-bit integers (`[-2^63, 2^63 - 1]`) in decimal (rejecting leading zeros), lowercase `0x` hex, `0o` octal, and `0b` binary (rejecting signs on radix literals), with strict underscore placement and overflow rejection (`ERR_INT_OVERFLOW`, after full token syntax validation). Floats decode via `decimal.f64` (exact IEEE-754 binary64, including `inf`, `+inf`, `-inf`, `nan`, `+nan`, `-nan`, `-0.0`, IEEE-754 overflow to `±inf` / underflow to `±0.0`, and arbitrarily long underscore-laden literals normalized into a 1 KiB stack buffer with 768-digit + sticky precision).
- **Booleans & RFC 3339 Dates/Times:** Lowercase `true`/`false`, Offset Date-Time (`Z`/`z`/`±HH:MM`, preserving `-00:00` via `EV_FLAG_DT_OFFSET_NEG0`), Local Date-Time (`T`, `t`, or single space separator), Local Date (`YYYY-MM-DD`), and Local Time (`HH:MM:SS[.frac]` truncated to nanosecond precision), with strict Gregorian leap-year calendar validation. Seconds are restricted to `00..59` (rejecting RFC 3339 leap-second `:60` to match the `toml-test` v1.0.0 suite).
- **Encoding & control safety:** Strict RFC 3629 UTF-8 validation across all comments and strings, strict rejection of forbidden control characters (`0x00..0x08`, `0x0B`, `0x0C`, `0x0E..0x1F`, `0x7F`), strict LF/CRLF enforcement (bare CR `0x0D` rejected everywhere), and UTF-8 BOM (`EF BB BF`) rejected as non-bare-key bytes per TOML v1.0.0.

## Architecture, Scope & Limits

- **Zero heap allocation:** Caller-owned 32-byte `TomlCursor` (on x86-64 C ABI) with a bit-packed 64-level container stack (`MAX_DEPTH = 64`), 1-based line tracking, and sticky error state. Callers of `rhn_toml_pull_next` must pull through `ERR_EOF` to enforce trailing-token checks after the final statement.
- **Single-buffer cap:** Input slices are capped at **256 MiB** (`MAX_INPUT_SIZE = 268_435_456` bytes).
- **Streaming pull & validation scope:** As a zero-allocation streaming pull parser, `pull_next` and `validate` enforce the full TOML v1.0.0 lexical and syntactic grammar without building an unbounded symbol table; cross-document semantic checks such as duplicate keys or table redefinition belong in the consuming application or DOM builder.
- **Skipping values:** `skip_value` / `rhn_toml_skip_value` must be called immediately after receiving an `EV_KEY` event with `EV_FLAG_KEY_LAST` (when positioned after `=`). Calling it in any other state sets sticky `ERR_INVALID_ARG`.
- **C ABI & `--checked-exports`:** Every `export c` symbol (`rhn_toml_*`) ships with a `<sym>_checked` defensive boundary wrapper. Check `status == RHENIUM_CHECKED_OK` first, then inspect `*out_result` (`ERR_OK` on success; `ERR_EOF` on clean end of a pull loop). `rhn_toml_cursor_init_checked(TomlCursor *cur)` returns `rhenium_checked_status_t` directly (with no `out_result` parameter). Note that the generated C header emits structs and function prototypes only; numeric constant values are listed below (and exported as `pub const` in `toml.pull.rhi`).

## Constants Reference

### Error Codes

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Success |
| `1` | `ERR_EOF` | Clean end of TOML document |
| `2` | `ERR_UNEXPECTED_EOF` | Unterminated string, container, key, or statement |
| `3` | `ERR_UNEXPECTED_TOKEN` | Unexpected syntax, trailing comma in inline table, missing separator, or trailing token on line |
| `4` | `ERR_DEPTH_LIMIT` | Array / inline-table nesting exceeds `MAX_DEPTH` (`64`) |
| `5` | `ERR_INVALID_UTF8` | Invalid RFC 3629 UTF-8 in comment or string |
| `6` | `ERR_INVALID_CONTROL` | Forbidden control char (`0x00..0x08`, `0x0B`, `0x0C`, `0x0E..0x1F`, `0x7F`) or bare CR (`0x0D`) |
| `7` | `ERR_INVALID_ESCAPE` | Unknown escape, truncated `\u`/`\U`, surrogate (`U+D800..U+DFFF`), or `> U+10FFFF` |
| `8` | `ERR_INVALID_KEY` | Malformed/empty key or multiline string used as key |
| `9` | `ERR_INVALID_NUMBER` | Malformed integer/float syntax, leading zero, or invalid underscore placement |
| `10` | `ERR_INT_OVERFLOW` | Integer outside signed 64-bit `[-2^63, 2^63 - 1]` |
| `11` | `ERR_INVALID_DATETIME` | Malformed RFC 3339 date/time, invalid calendar day/leap year, `:60` second, or out-of-range offset |
| `12` | `ERR_BUFFER_TOO_SMALL` | Caller buffer too small in `unescape_string` |
| `13` | `ERR_INVALID_ARG` | Input `> 256 MiB`, invalid unescape flags, invalid `skip_value` state, or corrupted cursor |

### Event Kinds (`TomlEvent.kind`)

| Value | Constant | Value | Constant | Value | Constant |
| ---: | --- | ---: | --- | ---: | --- |
| `0` | `EV_EOF` | `6` | `EV_STRING` | `12` | `EV_LOCAL_DATE` |
| `1` | `EV_TABLE_BEGIN` | `7` | `EV_INT` | `13` | `EV_LOCAL_TIME` |
| `2` | `EV_TABLE_END` | `8` | `EV_FLOAT` | `14` | `EV_ARRAY_BEGIN` |
| `3` | `EV_ARRAY_TABLE_BEGIN` | `9` | `EV_BOOL` | `15` | `EV_ARRAY_END` |
| `4` | `EV_ARRAY_TABLE_END` | `10` | `EV_OFFSET_DATETIME` | `16` | `EV_INLINE_TABLE_BEGIN` |
| `5` | `EV_KEY` | `11` | `EV_LOCAL_DATETIME` | `17` | `EV_INLINE_TABLE_END` |

### Event Flags (`TomlEvent.flags`), Unescape Options & Limits

- **Flags:** `EV_FLAG_BOOL_TRUE = 1`, `EV_FLAG_STR_BARE = 2`, `EV_FLAG_STR_BASIC = 4`, `EV_FLAG_STR_ML_BASIC = 8`, `EV_FLAG_STR_LITERAL = 16`, `EV_FLAG_STR_ML_LITERAL = 32`, `EV_FLAG_HAS_ESCAPE = 64`, `EV_FLAG_HAS_CRLF = 128`, `EV_FLAG_KEY_CONT = 256`, `EV_FLAG_KEY_LAST = 512`, `EV_FLAG_DT_UTC_Z = 1024`, `EV_FLAG_DT_OFFSET_NEG0 = 2048`.
- **Unescape options:** `UNESCAPE_NONE = 0`, `UNESCAPE_PRESERVE_CRLF = 1`.
- **Limits:** `MAX_DEPTH = 64`, `MAX_INPUT_SIZE = 268435456` (256 MiB).

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
