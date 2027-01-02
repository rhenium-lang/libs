# Verified WebAssembly Binary Validator & Inspector (`wasm_bin.parser`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation WebAssembly Core 2.0 (plus selected standardized extensions) binary (`.wasm`) structural validator and streaming inspector written in Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **1,585/1,585** elementary proof obligations, `domain_step=0`, zero undefined external symbols in `nm -u`).

## Validation Scope (Structural vs. Execution)

`validate_module` / `validate_module_with_flags` is a **single-pass, $O(n)$, zero-allocation binary structural validator**, not a full WebAssembly execution/bytecode validator:

- **What `ERR_OK` guarantees:**
  - Valid `\0asm` magic and version `1` preamble.
  - Strictly bounded LEB128 (`u32`, `s32`, `s33`, `s64`, `u64`), RFC 3629 UTF-8 names, canonical section ordering with no duplicate non-custom sections, and exact byte consumption inside every section (zero trailing garbage).
  - Valid function/value/reference/tag types, table and memory limits (`min <= max`, Core 2.0 `<= 65,536`-page memory cap), global mutability (`0`/`1`), typed and stack-balanced constant expressions (`depth == 1` at `0x0b`), `start` function `[] -> []` signature, all 8 Element segment modes (`0..7`), all 3 Data segment modes (`0..2`), checked `u32` locals-sum bounds (`ERR_LOCALS_OVERFLOW`), non-empty function bodies ending in `0x0b`, `Function == Code` count parity, `DataCount == Data` count parity, and valid cross-section index ranges.
- **What requires a full semantic/execution validator (not checked here):**
  - Function body bytecode decoding beyond compressed locals, body length, and trailing `0x0b` (inner control-flow balance and `memory.init`/`data.drop` DataCount requirements are not decoded).
  - `global.get` target immutability and value-type matching in constant expressions, `Tag` empty-result signature checks, active-element/table `reftype` matching, and duplicate export-name detection (omitted to keep validation single-pass $O(n)$ with zero heap allocation).
  - **Consumer DoS note:** Valid WebAssembly binaries can declare up to `UINT32_MAX` locals in a few bytes (`WasmCodeBody.total_locals`); consumers allocating per-local storage must enforce their own application cap before allocating.

## Validation Modes (`WASM_FLAG_DEFAULT` vs. `WASM_FLAG_STRICT_CORE_2`)

Unknown flag bits outside `WASM_FLAG_STRICT_CORE_2` fail closed with `ERR_INVALID_FLAGS` (`26`).

| Feature | `WASM_FLAG_DEFAULT` (`0`) | `WASM_FLAG_STRICT_CORE_2` (`1`) |
| --- | --- | --- |
| Core 2.0 sections `0..12`, all 7 Core 2.0 `valtype`s | Accepted | Accepted |
| Exception Handling `Tag` section (`13`) & `EXT_TAG` (`4`) | Accepted (between Memory `5` and Global `6`) | Rejected (`ERR_INVALID_SECTION_ID` / `ERR_INVALID_KIND`) |
| Exception Handling `exnref` (`0x69`) reference/value type | Accepted | Rejected (`ERR_INVALID_TYPE`) |
| Extended Constant Expressions (`i32`/`i64` `add`/`sub`/`mul`) | Accepted (stack-balanced & type-checked) | Rejected (`ERR_INVALID_EXPR`; single const op only) |
| Multi-Memory (`imported_mems + mem_count > 1`) | Accepted | Rejected (`ERR_TOO_MANY_MEMORIES`) |
| `global.get` index scope in Global / Element / Data const exprs | Earlier defined + imported globals | Imported globals only |

## Features & Iterators

- **Strict Preamble & Bounded LEB128 (`u32`, `s32`, `s33`, `s64`, `u64`):** Enforces exact byte limits (`<= 5` bytes for 32/33-bit, `<= 10` bytes for 64-bit) and rejects invalid unused upper/sign-extension bits on the terminal byte.
- **Strict RFC 3629 UTF-8 (`validate_utf8_slice`, `read_utf8_name`):** Rejects overlong sequences, UTF-16 surrogates (`U+D800..U+DFFF`), codepoints `> U+10FFFF`, and truncated sequences.
- **Streaming Section & Payload Iterators:**
  - `WasmSectionIter`, `WasmCustomSection`, `WasmTypeIter`, `WasmImportIter`, `WasmFuncIter`, `WasmTableIter`, `WasmMemIter`, `WasmTagIter`, `WasmGlobalIter`, `WasmExportIter`, `parse_start_section`, `WasmElemIter`, `WasmElemItemIter` (walks both `funcidx` and typed constant-expression element items), `parse_datacount_section`, `WasmCodeIter`, `WasmLocalIter` (revalidates `WasmCodeBody` spans and checked `u32` locals sums), and `WasmDataIter`.
  - **Iterator contracts:** Callers must drive each section iterator until `ERR_EOF` to catch trailing garbage (`ERR_TRAILING_BYTES`). Individual section iterators validate local binary grammar and types (not cross-section index bounds — use `validate_module*` for cross-section checks). Errors leave iterators permanently inactive (`ERR_INVALID_STATE` on subsequent calls); `ERR_EOF` is repeatable.
  - **LEB128/name `out_next` on error:** Preserves `pos` on decode/truncation errors and zeroes to `0` on `ERR_INVALID_STATE` (`pos > end` or `end > buf.len`).

## Error Codes & C/C++ ABI Contract

Include the companion constants header `wasm_defs.h` alongside the compiler-generated `build/wasm_parser.h` (`WASM_ERR_*`, `WASM_FLAG_*`, `WASM_SEC_*`, `WASM_VALTYPE_*`, `WASM_EXT_*`, `WASM_SEG_MODE_*`).

| Code | Rhenium Constant | C Macro (`wasm_defs.h`) | Meaning |
| ---: | --- | --- | --- |
| `0` | `ERR_OK` | `WASM_ERR_OK` | Operation succeeded. |
| `1` | `ERR_EOF` | `WASM_ERR_EOF` | Iterator reached end of section/module with exact byte consumption. |
| `2` | `ERR_TRUNCATED` | `WASM_ERR_TRUNCATED` | Unexpected end of module, section, LEB128, UTF-8 name, or payload. |
| `3` | `ERR_INVALID_MAGIC` | `WASM_ERR_INVALID_MAGIC` | Missing `\0asm` header magic. |
| `4` | `ERR_INVALID_VERSION` | `WASM_ERR_INVALID_VERSION` | Unsupported binary version (must be `1`). |
| `5` | `ERR_LEB_OVERLONG` | `WASM_ERR_LEB_OVERLONG` | LEB128 exceeded 5 bytes (`u32`/`s32`/`s33`) or 10 bytes (`s64`/`u64`). |
| `6` | `ERR_LEB_OVERFLOW` | `WASM_ERR_LEB_OVERFLOW` | Invalid unused upper or sign-extension bits in terminal LEB128 byte. |
| `7` | `ERR_INVALID_SECTION_ID` | `WASM_ERR_INVALID_SECTION_ID` | Unknown or disallowed section ID. |
| `8` | `ERR_SECTION_ORDER` | `WASM_ERR_SECTION_ORDER` | Known section appeared out of canonical WebAssembly order. |
| `9` | `ERR_DUPLICATE_SECTION` | `WASM_ERR_DUPLICATE_SECTION` | Duplicate non-custom section ID. |
| `10` | `ERR_TRAILING_BYTES` | `WASM_ERR_TRAILING_BYTES` | Unconsumed trailing bytes inside a section payload. |
| `11` | `ERR_INVALID_UTF8` | `WASM_ERR_INVALID_UTF8` | Invalid RFC 3629 UTF-8 in custom, import, or export name. |
| `12` | `ERR_INVALID_TYPE` | `WASM_ERR_INVALID_TYPE` | Invalid type byte, const-expr type mismatch, or non-`[]->[]` `start` signature. |
| `13` | `ERR_INVALID_LIMITS` | `WASM_ERR_INVALID_LIMITS` | Invalid limits flag, `min > max`, or memory pages `> 65536`. |
| `14` | `ERR_INVALID_MUTABILITY` | `WASM_ERR_INVALID_MUTABILITY` | Global mutability byte not in `{0, 1}`. |
| `15` | `ERR_INVALID_KIND` | `WASM_ERR_INVALID_KIND` | Invalid import/export descriptor kind. |
| `16` | `ERR_INVALID_EXPR` | `WASM_ERR_INVALID_EXPR` | Empty, stack-imbalanced, or illegal constant expression opcode. |
| `17` | `ERR_INVALID_ELEMENT` | `WASM_ERR_INVALID_ELEMENT` | Invalid element segment flags (`> 7`) or `elemkind` (`!= 0x00`). |
| `18` | `ERR_INVALID_DATA_SEG` | `WASM_ERR_INVALID_DATA_SEG` | Invalid data segment mode (`> 2`). |
| `19` | `ERR_INVALID_CODE_BODY` | `WASM_ERR_INVALID_CODE_BODY` | Empty code expression or missing trailing `0x0b` (`end`). |
| `20` | `ERR_LOCALS_OVERFLOW` | `WASM_ERR_LOCALS_OVERFLOW` | Sum of local counts in a function body exceeded `UINT32_MAX`. |
| `21` | `ERR_INDEX_OUT_OF_BOUNDS` | `WASM_ERR_INDEX_OUT_OF_BOUNDS` | Type, function, table, memory, global, or tag index out of bounds. |
| `22` | `ERR_FUNC_CODE_MISMATCH` | `WASM_ERR_FUNC_CODE_MISMATCH` | Function section count did not match Code section body count. |
| `23` | `ERR_DATA_COUNT_MISMATCH` | `WASM_ERR_DATA_COUNT_MISMATCH` | DataCount value did not match Data section segment count. |
| `24` | `ERR_TOO_MANY_MEMORIES` | `WASM_ERR_TOO_MANY_MEMORIES` | More than 1 memory under `WASM_FLAG_STRICT_CORE_2`. |
| `25` | `ERR_INVALID_STATE` | `WASM_ERR_INVALID_STATE` | Uninitialized, inactive (post-error), or out-of-bounds caller state. |
| `26` | `ERR_INVALID_FLAGS` | `WASM_ERR_INVALID_FLAGS` | Unknown or reserved bit set in `flags`. |

**Aliasing & `--checked-exports` contract:** All pointer arguments passed to any `rhn_wasm_*` call must be disjoint, properly aligned, non-null, and backed by an immutable input buffer for the duration of the call. Every `export c` symbol ships with a `<sym>_checked` wrapper generated by `--checked-exports`; callers must check **both** `status == RHENIUM_CHECKED_OK` and `rc == WASM_ERR_OK`:

```c
#include "wasm_defs.h"
#include "wasm_parser.h"

WasmModuleSummary summary;
uint32_t rc = 0;
rhenium_checked_status_t st = rhn_wasm_validate_module_checked(buf, len, &summary, &rc);
if (st != RHENIUM_CHECKED_OK || rc != WASM_ERR_OK) {
    // Reject: either C boundary check failed (st != 0) or Wasm validation failed (rc != 0).
}
```

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`) and `nm` in `PATH`.

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
# Optional real-world .wasm samples:
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert \
           WASM_SAMPLES="/path/to/a.wasm /path/to/b.wasm"
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
