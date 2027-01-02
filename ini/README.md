# Verified Streaming INI / `.env` / Gitconfig-Style Parser & Escaping Writer (`ini.parser`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation streaming INI, `.env`, and gitconfig-style section pull parser, validator, value unescaper, and atomic escaping writer written in pure Rhenium, certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **1,429/1,429** elementary kernel-verified proof obligations, `domain_step=0`, zero undefined external object symbols verified via `nm -u`).

## Features

- **Streaming pull parser (`IniCursor`):**
  - Standard `[section]` headers, optional gitconfig-style `[section "subsection"]` headers (`OPT_ALLOW_SUBSECTION`), and optional flat `.env` mode (`OPT_NO_SECTIONS`).
  - Key-value pairs (`key = value`), optional colon delimiter (`key: value` via `OPT_ALLOW_COLON`), and optional `.env` `export KEY=VALUE` prefix (`OPT_ALLOW_EXPORT`). Only `export` followed by horizontal whitespace triggers the prefix: `export=val` parses as a literal key named `export`, whereas `export = val` is rejected with `ERR_EMPTY_KEY`.
  - Full-line `;` and `#` comments (independently disableable via `OPT_NO_SEMI_COMMENT` / `OPT_NO_HASH_COMMENT`) and configurable inline comments: disabled by default, enabled on unquoted values, keys before delimiters, and after `]` or closing quotes via `OPT_INLINE_COMMENTS`, or enabled only when preceded by horizontal whitespace via `OPT_INLINE_COMMENTS_WS` (preserving values such as `COLOR=#ff00aa` and `URL=https://a#frag` while stripping `PORT=8080 # default`).
  - Single-quoted (`'...'` literal) and double-quoted (`"..."` with `\n`, `\r`, `\t`, `\\`, `\"` escapes) values, optional multiline quoted values (`OPT_MULTILINE_QUOTED`), optional unquoted whitespace preservation (`OPT_PRESERVE_WS`), and optional leading UTF-8 BOM stripping (`OPT_ALLOW_BOM`).
  - With `OPT_PRESERVE_WS`, whitespace after the delimiter is still skipped when the value begins with `'` or `"` (so `k = "v"` remains a quoted value); on unquoted values, leading and trailing whitespace up to EOL or an active inline comment is preserved verbatim (e.g. `a=1 # c` with `OPT_PRESERVE_WS | OPT_INLINE_COMMENTS_WS` yields `"1 "`).
  - Strict CRLF/LF 1-based line tracking and strict rejection of NUL bytes (`0x00`), bare CR (`0x0D` not followed by `0x0A`), unclosed brackets, empty sections, unclosed quotes, invalid/truncated escapes, empty keys, missing delimiters, and trailing garbage.
- **Gitconfig-style INI scope (`OPT_PRESET_GITCONFIG`):**
  - `OPT_PRESET_GITCONFIG` (`OPT_ALLOW_SUBSECTION | OPT_INLINE_COMMENTS`) supports `[section]` (whitespace-free section names), `[section "subsection"]`, `;`/`#` inline comments, and single/double-quoted values. It is **not** a full `git-config(1)` implementation:
    - **Rejected with errors:** valueless boolean keys (`[core]\nbare` → `ERR_MISSING_DELIM`), same-line `[sec] k = v` (`ERR_TRAILING_GARBAGE`), and `\b` escapes (`ERR_INVALID_ESCAPE`).
    - **Parsed with INI semantics (returns `ERR_OK`, differing from `git-config(1)`):** trailing `\` in unquoted values is kept verbatim (no backslash line continuation), backslashes inside unquoted values (e.g. `C:\dir` or `a\\b`) are preserved verbatim without escaping, mid-value quotes (`x "y # z"`) do not protect `#`/`;` from inline comments, `'...'` is parsed as a literal quoted string rather than literal `'` characters, and both double-quoted values and subsections decode `\n`, `\r`, `\t`, `\\`, `\"` uniformly (rather than git's subsection escape collapsing).
- **Value & subsection unescaper (`unescape_value` / `rhn_ini_unescape_value`):**
  - Formally proved `out_len <= raw.len` and `out_len <= dst.len`.
  - Pass `ev.flags` directly as `val_flags` for both `EV_KV` values and `EV_SECTION` subsections (`EV_FLAG_HAS_SUBSECTION` automatically selects double-quoted unescaping; passing `EV_FLAG_DOUBLE_QUOTED` explicitly also works). Passing `EV_FLAG_HAS_ESCAPE` without double-quoted/subsection mode returns `ERR_INVALID_ARG`.
  - Normalizes raw multiline CRLF to LF by default or preserves CRLF via `UNESCAPE_PRESERVE_CRLF` (explicit `\r\n` escapes always decode to `0x0D 0x0A`). Rejects raw LF in unquoted mode (`ERR_INVALID_ARG`), bare CR (`ERR_BARE_CR`), NUL (`ERR_NUL_BYTE`), and raw unescaped quotes (`ERR_UNCLOSED_QUOTE`). On error, `out_len` is `0`, though `dst` may contain partially written prefix bytes.
- **Atomic escaping writer (`IniWriter`):**
  - Emits `[section]`, `[section "escaped_subsection"]`, `[export ]key = value` (or `:`, compact, always-quoted, LF/CRLF), comments (`#` / `;`), and blank lines directly into a caller-provided buffer.
  - Automatically double-quotes and escapes values with leading/trailing horizontal whitespace, quotes (`"` / `'`), backslashes, newlines, CRs, tabs, `#`, or `;` (and empty values when non-compact).
  - Validates keys strictly to prevent cross-mode injection (rejecting empty keys, leading/trailing whitespace, leading `[`, leading UTF-8 BOM, `=`, `:`, `#`, `;`, LF, CR, NUL, keys starting with `export `, and bare `export` in non-compact non-export mode).
  - **Writer↔Reader pairing:** Match delimiters (`WOPT_COLON_DELIM` ↔ `OPT_ALLOW_COLON`), export prefix (`WOPT_EXPORT` ↔ `OPT_ALLOW_EXPORT`), comment markers (`#` for `.env` / `OPT_NO_SEMI_COMMENT`), whitespace-free section names when targeting `OPT_ALLOW_SUBSECTION`, and `WOPT_COMPACT_DELIM` or `WOPT_ALWAYS_QUOTE` when targeting `OPT_PRESERVE_WS`.
  - **Security note for `.env` (`WOPT_EXPORT`):** `WOPT_EXPORT` emits dotenv-format `export KEY=...` lines using double-quoted `\n\r\t\"\\` escapes for INI/`.env` parsers. **Do not `source` or `eval` writer output in a POSIX shell**, as values containing `$()`, backticks, or `$VAR` are not shell-escaped.
  - Atomic buffer-capacity and argument validation: on `ERR_BUFFER_TOO_SMALL`, `ERR_NUL_BYTE`, or `ERR_INVALID_ARG`, writes zero bytes and leaves `w.pos` unchanged.

## Architecture, Scope & Limits

- **Zero heap allocation:** Caller-owned 24-byte `IniCursor` and 16-byte `IniWriter` (on x86-64 C ABI) with zero undefined external object symbols.
- **Single-buffer cap:** Parser inputs, writer destinations, and writer field slices are capped at **256 MiB** (`MAX_INPUT_SIZE = 268_435_456` bytes). In `rhn_ini_unescape_value`, `raw.len` is capped at 256 MiB (`dst.len` is unbounded).
- **Line counting (`IniScanStats.lines`):** Records the final 1-based cursor line number at EOF (so `""` and `"a=1"` report `1`, while `"a=1\n"` reports `2`), or the 1-based offending line (`== error_line`) on error.
- **Streaming lexical/syntactic scope:** As a zero-allocation streaming pull parser, `pull_next` and `validate` enforce lexical and syntactic rules without building a symbol table; duplicate-key override policy belongs in the caller.
- **C ABI & `--checked-exports`:** Every `export c` symbol (`rhn_ini_*`) ships with a `<sym>_checked` boundary wrapper returning `rhenium_checked_status_t` and writing the function result to `*out_result`. The generated C header (`build/ini_parser.h`) emits structs and prototypes only; numeric constant values are listed below (and exported as `pub const` in `ini.parser.rhi`).

## Constants Reference

### Error Codes

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Success |
| `1` | `ERR_EOF` | Clean end of document |
| `2` | `ERR_UNCLOSED_SECTION` | `[section` missing closing `]` |
| `3` | `ERR_EMPTY_SECTION` | Empty section header (`[]`, `[   ]`, or `["sub"]`) |
| `4` | `ERR_INVALID_SECTION` | Section disallowed (`OPT_NO_SECTIONS`), nested `[`, or malformed subsection header |
| `5` | `ERR_EMPTY_KEY` | Missing key before `=`/`:` or after `export ` |
| `6` | `ERR_MISSING_DELIM` | Non-empty, non-comment line (or inline comment before delimiter) without `=` (or `:` if enabled) |
| `7` | `ERR_UNCLOSED_QUOTE` | Missing closing `'`/`"`, raw newline in single-line quote, or raw quote in standalone `unescape_value` |
| `8` | `ERR_INVALID_ESCAPE` | Unknown or truncated escape in double-quoted value or subsection |
| `9` | `ERR_TRAILING_GARBAGE` | Unexpected trailing text after `]` or closing quote |
| `10` | `ERR_NUL_BYTE` | NUL byte (`0x00`) encountered in input or writer argument |
| `11` | `ERR_BARE_CR` | Bare CR (`0x0D` not followed by `0x0A`) |
| `12` | `ERR_BUFFER_TOO_SMALL` | Caller buffer too small in `unescape_value` or `IniWriter` |
| `13` | `ERR_INVALID_ARG` | Invalid option mask, mutually exclusive inline-comment flags, raw LF in unquoted `unescape_value`, oversized buffer, invalid writer input, or corrupted cursor/writer |

### Option Flags, Event Kinds & Flags

- **Parser options (`OPT_*`):** `OPT_DEFAULT = 0`, `OPT_ALLOW_COLON = 1`, `OPT_ALLOW_SUBSECTION = 2`, `OPT_ALLOW_EXPORT = 4`, `OPT_NO_SECTIONS = 8`, `OPT_NO_HASH_COMMENT = 16`, `OPT_NO_SEMI_COMMENT = 32`, `OPT_INLINE_COMMENTS = 64`, `OPT_INLINE_COMMENTS_WS = 128`, `OPT_PRESERVE_WS = 256`, `OPT_MULTILINE_QUOTED = 512`, `OPT_ALLOW_BOM = 1024`.
- **Parser presets:** `OPT_PRESET_DOTENV = 1708` (`OPT_ALLOW_EXPORT | OPT_NO_SECTIONS | OPT_NO_SEMI_COMMENT | OPT_INLINE_COMMENTS_WS | OPT_MULTILINE_QUOTED | OPT_ALLOW_BOM`), `OPT_PRESET_GITCONFIG = 66` (`OPT_ALLOW_SUBSECTION | OPT_INLINE_COMMENTS`).
- **Event kinds (`EV_*`):** `EV_EOF = 0`, `EV_SECTION = 1`, `EV_KV = 2`.
- **Event flags (`EV_FLAG_*`):** `EV_FLAG_SINGLE_QUOTED = 1`, `EV_FLAG_DOUBLE_QUOTED = 2`, `EV_FLAG_HAS_ESCAPE = 4`, `EV_FLAG_HAS_CRLF = 8`, `EV_FLAG_EXPORTED = 16`, `EV_FLAG_HAS_SUBSECTION = 32`, `EV_FLAG_COLON_DELIM = 64`.
- **Unescape options (`UNESCAPE_*`):** `UNESCAPE_NONE = 0`, `UNESCAPE_PRESERVE_CRLF = 1`.
- **Writer options (`WOPT_*`):** `WOPT_DEFAULT = 0`, `WOPT_CRLF = 1`, `WOPT_COLON_DELIM = 2`, `WOPT_COMPACT_DELIM = 4`, `WOPT_EXPORT = 8`, `WOPT_ALWAYS_QUOTE = 16`.
- **Limits:** `MAX_INPUT_SIZE = 268435456` (256 MiB).

## Build, Certify & Test

Requires GNU Make >= 4.3 (for grouped targets `&:`) and a Rhenium toolchain supporting kernel-only `.rhcert` proofs and `--checked-exports`.

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
