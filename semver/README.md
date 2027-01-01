# Verified SemVer 2.0.0 Parser, Comparator, Formatter & Range Matcher (`semver.v2`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation SemVer 2.0.0 parser, exact §11 precedence comparator, atomic formatter, and streaming version-requirement matcher written in pure Rhenium, with memory, bounds, arithmetic-overflow, span-bounds, and termination safety certified under `--minimal-tcb --no-abort-alloc --verify-translation --checked-exports` (**764/764** elementary proof obligations: `interval=194, farkas=570, const=0, domain_step=0`; `nm -u` empty).

## Features & Contracts

- **Strict SemVer 2.0.0 BNF Parser (`semver_parse`, `semver_validate`):**
  - Enforces exact `MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]` syntax with zero-copy byte spans (`pre_off`, `pre_len`, `build_off`, `build_len`) into the caller's source buffer, statically proving `pre_off <= src.len && pre_len <= src.len - pre_off` and `build_off <= src.len && build_len <= src.len - build_off`.
  - Rejects leading zeros on numeric `major`/`minor`/`patch` (`01.0.0`, `00.0.0`) and pure-numeric pre-release identifiers (`1.0.0-01`, `1.0.0-00`), while permitting leading zeros on alphanumeric pre-release identifiers (`1.0.0-01a`, `1.0.0-0-1`) and build metadata (`1.0.0+001`, `1.0.0+00.01`).
  - Rejects leading `v`, whitespace, partial versions, empty/consecutive-dot identifiers, non-ASCII bytes, and `u64` core overflow (within a single version or requirement string, syntax errors take precedence over `u64` overflow). Zeroes `out_ver` on any error.
- **Exact SemVer 2.0.0 §11 Precedence & Equality (`semver_cmp`, `semver_cmp_parts`, `semver_cmp_parsed`, `semver_cmp_full`, `semver_eq_with_build`):**
  - `semver_cmp`, `semver_cmp_parts`, and native Rhenium `.rhi` helper `semver_cmp_parsed` implement exact SemVer 2.0.0 §11 precedence (`major` → `minor` → `patch` → release > pre-release → dot-separated pre-release identifiers where arbitrarily long pure-numeric identifiers are compared numerically with zero `u64` overflow via length-then-ASCII order, numeric < alphanumeric, alphanumeric in ASCII sort order, fewer fields < more fields), ignoring build metadata per §10/§11.1.
  - `semver_cmp_full` breaks §11 ties deterministically by build metadata (no build < has build, then ASCII bytewise comparison — a total-order convenience tie-breaker outside §11).
  - `semver_eq_with_build` tests exact equality including build metadata.
- **Atomic Formatter (`semver_format`):**
  - Validates `prerelease` and `build` slices (empty or valid SemVer 2.0.0 grammar), enforces `total_len <= MAX_VERSION_LEN` for round-trip closure with `semver_parse`, and checks output capacity before writing: on any error, `out_len` is `0` and `dst` is left untouched.
- **Zero-Allocation Streaming Version Requirement / Range Matcher (`semver_matches_req`, `semver_matches_req_parts`, `semver_matches_req_parsed`, `semver_validate_req`):**
  - **Semantics (npm-style with a stricter grammar):** SemVer 2.0.0 itself does not define range syntax. This matcher implements npm `node-semver`-style operator & wildcard semantics with a strict grammar:
    - Bare `1.2.3` is an exact match (`=1.2.3`), unlike Cargo's implicit caret (`^1.2.3`).
    - `>1.2` means `>=1.3.0` (excluding `1.3.0-alpha`, matching npm; Cargo permits `1.3.0-alpha` under `>1.2, >=1.3.0-alpha`).
    - `v` prefixes, Ruby `~>` pessimistics, `==`/`!=`, control characters (`\r`, `\n`), empty requirements, empty `||` clauses, single `|`, and leading/trailing/double commas are strictly rejected.
  - **Supported operators:** bare / `=` (exact on `M.m.p`, range on partial `M` / `M.m`), `>`, `>=`, `<`, `<=`, `^` (`0.0.x`, `0.x.y`, `>=1.x.y`, and partial `^0`/`^0.0`/`^0.m`/`^M`/`^M.m`), `~` (`~M`, `~M.m`, `~M.m.p`), `*`/`x`/`X` wildcards, and hyphen ranges `A - B` (mandatory horizontal whitespace `' '`/`'\t'` around `-`, rejecting chained or wildcard hyphens).
  - All upper-bound checks are mathematically overflow-free even when `major`, `minor`, or `patch == u64::MAX`.
  - Enforces strict pre-release opt-in per `||` OR-clause: a pre-release version only matches a clause if every comparator matches AND at least one comparator (or hyphen endpoint) in that clause carries a pre-release tag with the exact same `(major, minor, patch)`.
  - Always validates the **entire** requirement expression without short-circuiting past malformed later `||` clauses.

## Verification Scope (What Is and Is Not Formally Proved)

- **Formally proved by the `--minimal-tcb` elementary kernel (`764/764` obligations, `domain_step=0`):**
  - Memory safety (all array/slice indices statically in bounds), zero unintended integer overflow/underflow, zero division by zero, loop termination across all scanners/comparators/formatters/range loops, `semver_parse` zero-copy span bounds (`pre_off + pre_len <= src.len`, `build_off + build_len <= src.len`), and declared output bounds (`out_cmp in -1..=1`, `out_eq in 0..=1`, `out_matches in 0..=1`, `out_len <= dst.len`).
- **Translation validation & remaining trusted base:**
  - Built with `--verify-translation` (formal translation validation where supported, bounded differential validation on looped kernels). The compiler frontend/IR lowering, machine codegen, C wrapper glue, and linking remain in the trusted base; standalone `make verify` replays the emitted `.rhcert` against the minimal kernel and enforces empty `nm -u` (checking `nm`'s exit status), but does not re-link the certificate to `.o`/`.a`.
- **Not formally proved (tested by corpus, table-driven, 256-byte character-oracle, and randomized tests in `test/test_semver.c`):**
  - Exact SemVer 2.0.0 BNF grammar equivalence, §11 total-order algebra, formatter string equivalence, npm-style range-matching semantics, and error-path zeroing / untouched-`dst` postconditions.
  - `test/test_semver.c` tests the SemVer 2.0.0 valid/invalid corpus, a 256-byte identifier character oracle, `u64::MAX` & `MAX_VERSION_LEN`/`MAX_REQ_LEN` boundaries, the §11 precedence chain + arbitrarily long numeric pre-releases + 10,000-triple reflexivity/antisymmetry/transitivity fuzzing, exact-capacity atomic formatting + round-trip closure, a 151-case caret/tilde/wildcard/hyphen/OR/pre-release-opt-in range matrix (including `u64::MAX`), 56 malformed requirements, and all 10 `--checked-exports` C boundary wrappers.
  - Native Rhenium helpers `semver_cmp_parsed` and `semver_matches_req_parsed` are not exported in the C ABI (C callers pass zero-copy spans to `rhn_semver_cmp_parts` / `rhn_semver_matches_req_parts`); their contracts are composed and proved via `test/pos_semver_client.rhn` under `--check --minimal-tcb` and share the tested internal comparator/matcher kernels.

## Usage, Complexity & C ABI Notes

- **Prefer `*_checked` wrappers for C/C++ callers:** Use `<sym>_checked(..., int32_t *out_result)` by default. Read-only input slices (`a`/`b`, `ver_str`/`req_str`, `prerelease`/`build`) may safely alias each other, while output pointers/buffers (`out_ver`, `dst`, `out_cmp`, `out_eq`, `out_matches`, `out_len`, `out_result`) must be disjoint from inputs and from each other (enforced at runtime by `*_checked` with `RHENIUM_CHECKED_ERR_OVERLAP`; undefined behavior on unchecked `rhn_*` calls).
- **Input limits & worst-case runtime:** Version strings and pre-release/build slices are capped at **`MAX_VERSION_LEN = 4,096` bytes** (4 KiB; 16× npm's 256-char limit), and requirement expressions are capped at **`MAX_REQ_LEN = 16,384` bytes** (16 KiB). Worst-case requirement matching is $O(|ver| \cdot |req|)$ when many comparators share the candidate's `(major, minor, patch)` and rescan a long pre-release identifier; the 4 KiB × 16 KiB caps bound adversarial work to a few milliseconds without dynamic allocation.
- **Argument validation order:** Multi-argument functions (`semver_cmp`, `semver_cmp_full`, `semver_eq_with_build`, `semver_matches_req`) validate their first argument (`a` / `ver_str`) before validating their second argument (`b` / `req_str`); within each individual argument, syntax errors take precedence over `u64` overflow.

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded. |
| `-1` | `ERR_INVALID_ARG` | Version/pre/build/formatted length exceeds `MAX_VERSION_LEN` (4 KiB), requirement exceeds `MAX_REQ_LEN` (16 KiB), or invalid parsed span. |
| `-2` | `ERR_INVALID_SYNTAX` | Malformed SemVer 2.0.0 version, pre-release/build slice, or requirement expression. |
| `-3` | `ERR_OVERFLOW` | Syntactically valid numeric `major`/`minor`/`patch` exceeds `u64::MAX`. |
| `-4` | `ERR_BUFFER_TOO_SMALL` | Caller output buffer `dst` is smaller than formatted SemVer length (`dst` untouched, `out_len = 0`). |

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>`). See repository root `LICENSE-APACHE` and `LICENSE-MIT`.
