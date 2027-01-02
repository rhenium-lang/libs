// Companion C/C++ constants header for `zip.reader` (`zip_reader.h`).
// Mirrors every public status code, policy flag, compression method, GP flag,
// limit default, and workspace constant exported by `zip_reader.rhn`.
// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#pragma once

#include <stddef.h>
#include <stdint.h>

/* Status / error codes returned by `rhn_zip_*` APIs. */
#define ZIP_ERR_OK                     UINT32_C(0)
#define ZIP_ERR_EOF                    UINT32_C(1)
#define ZIP_ERR_TRUNCATED              UINT32_C(2)
#define ZIP_ERR_INVALID_EOCD           UINT32_C(3)
#define ZIP_ERR_UNSUPPORTED_MULTIDISK  UINT32_C(4)
#define ZIP_ERR_UNSUPPORTED_ZIP64      UINT32_C(5)
#define ZIP_ERR_INVALID_CD             UINT32_C(6)
#define ZIP_ERR_INVALID_LFH            UINT32_C(7)
#define ZIP_ERR_CD_LFH_MISMATCH        UINT32_C(8)
#define ZIP_ERR_UNSUPPORTED_ENCRYPTION UINT32_C(9)
#define ZIP_ERR_UNSUPPORTED_METHOD     UINT32_C(10)
#define ZIP_ERR_INVALID_DATA_DESC      UINT32_C(11)
#define ZIP_ERR_DEFLATE_ERROR          UINT32_C(12)
#define ZIP_ERR_SIZE_MISMATCH          UINT32_C(13)
#define ZIP_ERR_CRC32_MISMATCH         UINT32_C(14)
#define ZIP_ERR_OUTPUT_TOO_SMALL       UINT32_C(15)
#define ZIP_ERR_WORKSPACE_TOO_SMALL    UINT32_C(16)
#define ZIP_ERR_BOMB_LIMIT_EXCEEDED    UINT32_C(17)
#define ZIP_ERR_OVERLAPPING_ENTRIES    UINT32_C(18)
#define ZIP_ERR_UNSAFE_PATH            UINT32_C(19)
#define ZIP_ERR_INVALID_STATE          UINT32_C(20)
#define ZIP_ERR_INVALID_FLAGS          UINT32_C(21)
#define ZIP_ERR_INVALID_UTF8           UINT32_C(22)
#define ZIP_ERR_NOT_FOUND              UINT32_C(23)
#define ZIP_ERR_DUPLICATE_NAME         UINT32_C(24)
#define ZIP_ERR_UNREFERENCED_DATA      UINT32_C(25)

/* Validation & extraction policy flags (`ZipLimits.flags`). */
#define ZIP_FLAG_DEFAULT               UINT32_C(0)
#define ZIP_FLAG_REQUIRE_SAFE_PATHS    UINT32_C(1)
#define ZIP_FLAG_STRICT_MONOTONIC      UINT32_C(2)
#define ZIP_FLAG_DISABLE_RATIO_CHECK   UINT32_C(4)
#define ZIP_FLAG_ALLOW_GAPS            UINT32_C(8)

/* Supported PKWARE compression methods. */
#define ZIP_METHOD_STORED              UINT16_C(0)
#define ZIP_METHOD_DEFLATE             UINT16_C(8)

/* General-purpose bit flag masks. */
#define ZIP_GP_FLAG_ENCRYPTED          UINT16_C(0x0001)
#define ZIP_GP_FLAG_DATA_DESC          UINT16_C(0x0008)
#define ZIP_GP_FLAG_STRONG_ENC         UINT16_C(0x0040)
#define ZIP_GP_FLAG_UTF8               UINT16_C(0x0800)
#define ZIP_GP_FLAG_CD_MASKED          UINT16_C(0x2000)

/* Default limits and Deflate inflate workspace size (24 KiB = 6144 u32 words). */
#define ZIP_INFLATE_WORKSPACE_U32_LEN  ((size_t)6144)
#define ZIP_DEFAULT_MAX_ENTRY_BYTES    UINT64_C(67108864)   /* 64 MiB */
#define ZIP_DEFAULT_MAX_TOTAL_BYTES    UINT64_C(268435456)  /* 256 MiB */
#define ZIP_DEFAULT_MAX_RATIO          UINT32_C(100)
#define ZIP_DEFAULT_MAX_ENTRIES        UINT32_C(4096)
#define ZIP_HARD_MAX_STREAM_BYTES      ((size_t)536870912)  /* 512 MiB (zlib.inflate_v2 cap) */
