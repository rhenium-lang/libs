// Companion C/C++ constants header for `wasm_bin.parser` (`wasm_parser.h`).
// Mirrors every public status code, validation flag, section ID, value/reference
// type, import/export kind, and segment mode constant exported by `wasm_parser.rhn`.
// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#pragma once

#include <stdint.h>

/* Status / error codes returned by `rhn_wasm_*` APIs. */
#define WASM_ERR_OK                  UINT32_C(0)
#define WASM_ERR_EOF                 UINT32_C(1)
#define WASM_ERR_TRUNCATED           UINT32_C(2)
#define WASM_ERR_INVALID_MAGIC       UINT32_C(3)
#define WASM_ERR_INVALID_VERSION     UINT32_C(4)
#define WASM_ERR_LEB_OVERLONG        UINT32_C(5)
#define WASM_ERR_LEB_OVERFLOW        UINT32_C(6)
#define WASM_ERR_INVALID_SECTION_ID  UINT32_C(7)
#define WASM_ERR_SECTION_ORDER       UINT32_C(8)
#define WASM_ERR_DUPLICATE_SECTION   UINT32_C(9)
#define WASM_ERR_TRAILING_BYTES      UINT32_C(10)
#define WASM_ERR_INVALID_UTF8        UINT32_C(11)
#define WASM_ERR_INVALID_TYPE        UINT32_C(12)
#define WASM_ERR_INVALID_LIMITS      UINT32_C(13)
#define WASM_ERR_INVALID_MUTABILITY  UINT32_C(14)
#define WASM_ERR_INVALID_KIND        UINT32_C(15)
#define WASM_ERR_INVALID_EXPR        UINT32_C(16)
#define WASM_ERR_INVALID_ELEMENT     UINT32_C(17)
#define WASM_ERR_INVALID_DATA_SEG    UINT32_C(18)
#define WASM_ERR_INVALID_CODE_BODY   UINT32_C(19)
#define WASM_ERR_LOCALS_OVERFLOW     UINT32_C(20)
#define WASM_ERR_INDEX_OUT_OF_BOUNDS UINT32_C(21)
#define WASM_ERR_FUNC_CODE_MISMATCH  UINT32_C(22)
#define WASM_ERR_DATA_COUNT_MISMATCH UINT32_C(23)
#define WASM_ERR_TOO_MANY_MEMORIES   UINT32_C(24)
#define WASM_ERR_INVALID_STATE       UINT32_C(25)
#define WASM_ERR_INVALID_FLAGS       UINT32_C(26)

/* Validation flags accepted by `*_with_flags` entry points. */
#define WASM_FLAG_DEFAULT            UINT32_C(0)
#define WASM_FLAG_STRICT_CORE_2      UINT32_C(1)

/* Preamble & memory constants. */
#define WASM_HEADER_LEN              ((size_t)8)
#define WASM_VERSION_1               UINT32_C(1)
#define WASM_MAX_MEM_PAGES           UINT32_C(65536)

/* Section IDs. */
#define WASM_SEC_CUSTOM              UINT8_C(0)
#define WASM_SEC_TYPE                UINT8_C(1)
#define WASM_SEC_IMPORT              UINT8_C(2)
#define WASM_SEC_FUNCTION            UINT8_C(3)
#define WASM_SEC_TABLE               UINT8_C(4)
#define WASM_SEC_MEMORY              UINT8_C(5)
#define WASM_SEC_GLOBAL              UINT8_C(6)
#define WASM_SEC_EXPORT              UINT8_C(7)
#define WASM_SEC_START               UINT8_C(8)
#define WASM_SEC_ELEMENT             UINT8_C(9)
#define WASM_SEC_CODE                UINT8_C(10)
#define WASM_SEC_DATA                UINT8_C(11)
#define WASM_SEC_DATACOUNT           UINT8_C(12)
#define WASM_SEC_TAG                 UINT8_C(13)

/* Value / vector / reference / function type bytes. */
#define WASM_VALTYPE_I32             UINT8_C(0x7f)
#define WASM_VALTYPE_I64             UINT8_C(0x7e)
#define WASM_VALTYPE_F32             UINT8_C(0x7d)
#define WASM_VALTYPE_F64             UINT8_C(0x7c)
#define WASM_VALTYPE_V128            UINT8_C(0x7b)
#define WASM_VALTYPE_FUNCREF         UINT8_C(0x70)
#define WASM_VALTYPE_EXTERNREF       UINT8_C(0x6f)
#define WASM_VALTYPE_EXNREF          UINT8_C(0x69)
#define WASM_FUNCTYPE_TAG            UINT8_C(0x60)

/* External import / export descriptor kinds. */
#define WASM_EXT_FUNC                UINT8_C(0)
#define WASM_EXT_TABLE               UINT8_C(1)
#define WASM_EXT_MEM                 UINT8_C(2)
#define WASM_EXT_GLOBAL              UINT8_C(3)
#define WASM_EXT_TAG                 UINT8_C(4)

/* Element / data segment modes. */
#define WASM_SEG_MODE_ACTIVE         UINT8_C(0)
#define WASM_SEG_MODE_PASSIVE        UINT8_C(1)
#define WASM_SEG_MODE_DECLARATIVE    UINT8_C(2)
