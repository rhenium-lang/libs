# Security Policy

## Scope

Libraries in `rhenium-lang/libs` are written in statically verified, zero-`unsafe`, `--no-abort-alloc` Rhenium. We treat the following as security-relevant issues:

- **Parser or decoder safety bugs:** Any crafted Zlib or PNG input that triggers a crash, out-of-bounds memory access, unbounded memory allocation, infinite loop, or integer overflow in `zlib.*` or `png.*`.
- **C ABI boundary validation gaps:** Any C-exported entry point (`rhn_*`) that fails to validate caller-supplied lengths, dimensions, metadata sizes, or buffer bounds before entering verified code.
- **Specification validation bypasses:** Malformed headers, invalid checksums (CRC-32 / Adler-32), illegal chunk orderings, or out-of-range palette indices silently accepted as valid.

## Reporting a Vulnerability

**Please do not open public GitHub issues for exploitable vulnerabilities before coordinated triage.**

Use one of these private channels:

1. **GitHub Private Vulnerability Reporting (preferred):** [github.com/rhenium-lang/libs/security/advisories/new](https://github.com/rhenium-lang/libs/security/advisories/new) (or [github.com/rhenium-lang/rhenium/security/advisories/new](https://github.com/rhenium-lang/rhenium/security/advisories/new) for compiler/prover bugs)
2. **Email:** `security@rhenium-lang.org`

Please include:

- Minimal reproducing input (bytes or test harness)
- Exact `rheniumc` version, flags, and target triple
- Observed vs. expected error code or behavior
