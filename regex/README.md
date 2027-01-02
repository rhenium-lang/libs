# Verified ReDoS-Proof Linear-Time Thompson NFA / PikeVM Regex Engine (`regex.nfa`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation, guaranteed linear-time $O(n \cdot m)$ Thompson NFA / PikeVM regular expression engine written in Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`).

## Features & Complexity Guarantee

- **Zero backtracking, guaranteed $O(n \cdot m)$ ReDoS immunity:**
  - Generation-stamped lockstep state deduplication (`visited_gen[pc] == gen`) guarantees every NFA state is expanded at most once per input byte.
  - Classic exponential backtracking bombs such as `(a+)+b`, `(a|aa)+b`, `(a*)*c`, and `(a|a?)+b` on 10,000+ `'a'`s finish in hundreds of microseconds with linear ~2.0x scaling on 2x input size.
- **Zero heap allocation & iterative zero-recursion compiler:**
  - Caller-owned `RegexProg` (up to `MAX_STATES = 512`, `MAX_CLASSES = 64` 256-bit byte classes, `MAX_GROUPS = 9` capture slots: group 0 + up to 8 parenthesized captures) and reusable `RegexWork` execution scratchpad with an iterative undo-log DFS epsilon closure.
  - Execution functions (`rhn_regex_is_match`, `rhn_regex_find_first`, `rhn_regex_find_captures`, `rhn_regex_find_captures_from`) treat `prog` strictly as read-only and never mutate it.
  - Graceful `ERR_WORKSPACE_TOO_SMALL` and `ERR_NESTING_TOO_DEEP` reporting (`rhn_regex_compile_budget` supports tighter custom state limits `3..=512`).
- **Byte-oriented syntax & PikeVM semantics:**
  - Literals, escapes (`\d`, `\D`, `\w`, `\W`, `\s`, `\S`, `\xHH`, `\n`, `\r`, `\t`, `\f`, `\v`, `\0` rejecting octal `\00`..`\07`, escaped metacharacters), `.` (`FLAG_DOTALL`), `[...]` / `[^...]` byte character classes with ranges & escapes (rejecting unsupported POSIX `[:...:]`/`[....]`/`[=...=]` and raw unescaped `>= 0x80` bytes inside `[...]`; use `\xHH` for raw byte ranges), `|`, `(...)`, `(?:...)`, greedy & lazy `*`, `+`, `?`, `{m}`, `{m,}`, `{m,n}` (with nested skip-edge priority), anchors `^`, `$`, and ASCII `FLAG_ICASE`.
  - Patterns operate on raw bytes (multi-byte UTF-8 sequences should be grouped like `(?:é)+` if quantified).
  - When iterating all matches via `rhn_regex_find_captures_from`, callers must advance `start_pos` by at least 1 byte after an empty match (`start == end`) to avoid repeating the same zero-width match.
  - As in standard single-generation PikeVM implementations, multi-iteration nullable alternation bodies such as `(?:b||ab)+` may prune subsequent zero-width re-entries at the same byte offset to preserve strict $O(n \cdot m)$ time.

## C ABI Status & Flag Codes

| Code | Constant | Meaning |
| ---: | --- | --- |
| `1` | `ERR_NO_MATCH` | Execution succeeded; input did not match. |
| `0` | `ERR_OK` | Compile succeeded or input matched. |
| `-1` | `ERR_INVALID_PATTERN` | Syntax error (reversed range, unsupported `(?...)`, POSIX class, raw high byte in `[...]`). |
| `-2` | `ERR_WORKSPACE_TOO_SMALL` | Pattern exceeded state budget (`max_states <= 512`), 64 classes, or `MAX_REPEAT = 256`. |
| `-3` | `ERR_INVALID_ARG` | Invalid flags, invalid/uncompiled `RegexProg`, `start_pos > input.len`, or slice `> 256 MiB`. |
| `-4` | `ERR_UNCLOSED_GROUP` | Missing closing `)`. |
| `-5` | `ERR_UNMATCHED_PAREN` | Unexpected `)`. |
| `-6` | `ERR_UNCLOSED_CLASS` | Missing closing `]`. |
| `-7` | `ERR_INVALID_QUANTIFIER` | Unquantifiable target, double quantifier, malformed `{m,n}`, or `m > n`. |
| `-8` | `ERR_INVALID_ESCAPE` | Dangling `\`, invalid `\xHH`, octal `\00`..`\07`, or unknown escape. |
| `-9` | `ERR_TOO_MANY_GROUPS` | More than 8 parenthesized capturing groups (`MAX_GROUPS = 9` including group 0). |
| `-10` | `ERR_NESTING_TOO_DEEP` | Group nesting depth reached `MAX_DEPTH = 32` (up to 31 nested groups). |

Flags: `FLAG_DOTALL = 1` (`.` matches `\n`), `FLAG_ICASE = 2` (ASCII case-insensitive).

## Build & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
