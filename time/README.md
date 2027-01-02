# Verified Overflow-Free Calendar, RFC 3339 & RFC 9110 HTTP-Date (`time.rfc3339`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation proleptic Gregorian calendar, RFC 3339 / ISO-8601 timestamp parser & formatter, and RFC 9110 §5.6.7 IMF-fixdate HTTP-date parser & formatter written in pure Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **1,026/1,026** elementary proof obligations: `interval=584, farkas=442, const=0, domain_step=0`; `nm -u` empty).

## Features & Contracts

- **Overflow-free proleptic Gregorian calendar (`days_from_civil`, `try_days_from_civil`, `civil_from_days`, `is_leap_year`, `days_in_month`, `weekday_from_days`):**
  - Civil-date ↔ Unix-days conversion across years `-999_999..=+999_999` (`[-365_961_662, +364_522_971]` Unix days; `1970-01-01 = 0 = Thursday`).
  - Uses a 400-year-aligned nonnegative shift (`+1_000_000` years = `2,500` complete 400-year eras = `365,242,500` days) so every division and remainder operates on strictly bounded unsigned integers with zero signed truncation pitfalls and zero overflow.
  - `days_from_civil` assumes a valid calendar date (`1 <= day <= days_in_month(year, month)`) for bijective results; impossible days such as Feb 31 normalize into March. Native Rhenium callers without a prior calendar check should use `try_days_from_civil` (and all C ABI `rhn_time_*` entrypoints validate calendar dates automatically).
  - Exact weekday numbering (`0 = Sun .. 6 = Sat`) and proleptic Gregorian leap-year rules (`0000`, `2000`, `2024` leap; `1900`, `2100` non-leap; `-400`, `-4` leap; `-100`, `-1` non-leap).
- **Strict RFC 3339 timestamp parser & formatter (`parse_rfc3339`, `parse_rfc3339_allow_leap_second`, `parse_rfc3339_timestamp`, `format_rfc3339`, `format_rfc3339_datetime`):**
  - Full-buffer grammar: `YYYY-MM-DD[T|t| ]HH:MM:SS[.frac](Z|z|±HH:MM)` (20..35 bytes, zero leading/trailing whitespace or trailing garbage).
  - Fractional seconds require **1 to 9** ASCII digits when `.` is present; `.` with 0 digits or `> 9` digits returns `ERR_INVALID_SYNTAX` (narrower than RFC 3339's `1*DIGIT` so sub-nanosecond precision is never silently truncated).
  - Timezone offsets are bounded to `-23:59..=+23:59` (`-1439..=+1439` minutes). RFC 3339 §4.3 `-00:00` ("UTC, local offset unknown") sets `DT_FLAG_UNKNOWN_LOCAL_OFFSET` (`1`) in `DateTime.flags` and round-trips as `-00:00` via `format_rfc3339_datetime`. `format_rfc3339` emits canonical `Z` for `offset_minutes == 0` per RFC 3339 (does not distinguish RFC 9557's separate `Z` vs `+00:00` semantics).
  - **Leap-second policy:** Default `parse_rfc3339` and `parse_rfc3339_timestamp` enforce POSIX seconds `00..=59` (rejecting `:60` with `ERR_INVALID_TIME`) so UTC `DateTime` ↔ `(i64 unix_secs, u32 nanos)` is bijective. Explicit `parse_rfc3339_allow_leap_second` accepts `:60` **strictly** when the offset-adjusted UTC instant is `23:59` on the last day of a UTC calendar month per RFC 3339 §5.7 (without embedding a finite historical IERS table that would go stale on future announcements), sets `DT_FLAG_LEAP_SECOND` (`2`), and round-trips losslessly through `format_rfc3339_datetime`, while `datetime_to_timestamp` rejects leap seconds with `ERR_INVALID_TIME` rather than silently smearing them.
  - Formatting supports `frac_digits` in `0..=9` (truncating sub-precision digits without second rollover) and `FRAC_AUTO = 255` (omits `.frac` when `nanos == 0`, otherwise emits minimal 1..9 digits without trailing zeros). Output buffer writes are **atomic**: on any error (validation, range, or insufficient capacity), `out_len` is set to `0` and `out_buf` is left untouched.
- **Strict RFC 9110 §5.6.7 IMF-fixdate HTTP-date parser & formatter (`parse_http_date`, `parse_http_date_datetime`, `format_http_date`):**
  - Exact 29-byte `IMF-fixdate` grammar (`Sun, 06 Nov 1994 08:49:37 GMT`) with case-sensitive weekday/month abbreviations and literal `GMT` across years `0000..=9999`.
  - Validates calendar date (including leap-year Feb 29), time `00:00:00..=23:59:59`, and **proleptic Gregorian weekday consistency** (`ERR_WEEKDAY_MISMATCH` if the weekday abbreviation disagrees with `(year, month, day)`).
  - Intentionally rejects obsolete RFC 850 and ANSI C `asctime()` forms as well as leap second `:60`; callers requiring a full legacy RFC 9110 §5.6.7 recipient (which MUST accept all three HTTP-date formats) must handle obsolete formats separately.

## Verification Scope

- **Static proof certificate (kernel-only `.rhcert` + `--verify-translation`):** Proves memory safety, slice bounds safety, zero integer overflow/underflow, zero division-by-zero, valid output ranges (`year in [-999_999, +999_999]`, `month in 1..=12`, `day in 1..=31`, `weekday in 0..=6`, `out_len <= out_buf.len`), and termination across all code paths (`1,026/1,026` elementary kernel-checked witnesses, `domain_step=0`).
- **Exhaustive & differential test suite (`test/test_time.c`):** Verifies functional calendar bijection (`days_from_civil` ↔ `civil_from_days`), leap-year rules, and weekdays across every single day of `0000..=9999` (`3,652,425` days), independently anchored boundary spans near `±999,999` and century transitions, `10,017` differential checks against POSIX `gmtime_r`, RFC 3339 / RFC 9110 test vectors, invalid/adversarial inputs, atomic buffer preservation, and all 17 `--checked-exports` boundary wrappers.

## C ABI Status Codes & `--checked-exports` Contract

Scalar query functions (`rhn_time_is_leap_year`, `rhn_time_days_in_month`, `rhn_time_weekday_from_days`, `rhn_time_weekday_from_civil`) return a non-negative result on success or a negative error code. All other `rhn_time_*` functions return `0` (`ERR_OK`) or a negative error code, zeroing `out_*` scalar/struct parameters and leaving `out_buf` untouched on error.

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded. |
| `-1` | `ERR_INVALID_ARG` | Invalid `frac_digits` (`10..=254`) or unknown `DateTime.flags` bits. |
| `-2` | `ERR_INVALID_SYNTAX` | Malformed syntax, wrong length, invalid separators/digits, `0` or `> 9` fractional digits, wrong case, non-`GMT` literal, or trailing data. |
| `-3` | `ERR_INVALID_DATE` | Invalid proleptic Gregorian calendar date (e.g., month `0`/`13`, Feb 29 on non-leap year, Apr 31). |
| `-4` | `ERR_INVALID_TIME` | Invalid time-of-day (`hour > 23`, `minute > 59`, `second > 59`, disallowed `:60`, inconsistent `DT_FLAG_LEAP_SECOND`, or `nanos >= 1_000_000_000`). |
| `-5` | `ERR_INVALID_OFFSET` | Timezone offset outside `-23:59..=+23:59` (`-1439..=+1439` minutes) or `DT_FLAG_UNKNOWN_LOCAL_OFFSET` with non-zero offset. |
| `-6` | `ERR_WEEKDAY_MISMATCH` | RFC 9110 IMF-fixdate weekday abbreviation disagrees with the proleptic Gregorian calendar date. |
| `-7` | `ERR_OUT_OF_RANGE` | Year outside `[-999_999, +999_999]` (or `0000..=9999` for RFC 3339 / RFC 9110 formatting), or Unix days/seconds outside representable bounds. |
| `-8` | `ERR_BUFFER_TOO_SMALL` | Caller output buffer `out_buf` is smaller than required (`20..=35` B for RFC 3339, `29` B for IMF-fixdate). |

`rhn_time_datetime_to_timestamp` and `rhn_time_format_rfc3339_datetime` never modify `*dt`. Callers holding a `const DateTime *src` should pass a local 16-byte copy (`DateTime copy = *src;`) to preserve `-00:00` and `:60` flag metadata without casting away `const`.

### Using `--checked-exports` Wrappers

Every `export c` entrypoint ships with a `<sym>_checked(..., int32_t *out_result)` boundary wrapper returning `rhenium_checked_status_t`:

- `RHENIUM_CHECKED_OK (0)`: boundary checks passed and `*out_result` holds the domain return code (`0` or negative `ERR_*`).
- `RHENIUM_CHECKED_ERR_NULL_POINTER (1)`, `RHENIUM_CHECKED_ERR_OVERLAP (2)`, `RHENIUM_CHECKED_ERR_PRECONDITION (3)`, `RHENIUM_CHECKED_ERR_REFINEMENT (4)`, `RHENIUM_CHECKED_ERR_SIZE_OVERFLOW (5)`, `RHENIUM_CHECKED_ERR_MISALIGNED (6)`: rejected before invoking the kernel; neither `*out_result` nor other `out_*` parameters are written.

Always check **both** `st == RHENIUM_CHECKED_OK` and `rc == 0` (or `rc >= 0` for scalar queries).

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
