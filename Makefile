# SPDX-License-Identifier: Apache-2.0 OR MIT
.NOTPARALLEL:
.PHONY: all lib check test bench clean help

RHENIUM_ROOT ?=
ifneq ($(strip $(RHENIUM_ROOT)),)
  _RHN_ROOT_ABS := $(abspath $(RHENIUM_ROOT))
  _RHN_BIN_DIR  := $(if $(wildcard $(_RHN_ROOT_ABS)/build/bin/rheniumc),$(_RHN_ROOT_ABS)/build/bin,$(_RHN_ROOT_ABS)/bin)
  RHENIUMC            ?= $(_RHN_BIN_DIR)/rheniumc
  RHENIUM_VERIFY_CERT ?= $(_RHN_BIN_DIR)/rhenium-verify-cert
else
  RHENIUMC            ?= rheniumc
  RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
endif
AR                  ?= ar

MAKE_VARS := RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" CC="$(CC)" AR="$(AR)"
ifdef CXX
MAKE_VARS += CXX="$(CXX)"
endif
ifdef RHN_FLAGS
MAKE_VARS += RHN_FLAGS="$(RHN_FLAGS)"
endif
ifdef CFLAGS
MAKE_VARS += CFLAGS="$(CFLAGS)"
endif

all: lib

lib:
	$(MAKE) -C decimal   lib $(MAKE_VARS)
	$(MAKE) -C lz4       lib $(MAKE_VARS)
	$(MAKE) -C zlib      lib $(MAKE_VARS)
	$(MAKE) -C png       lib $(MAKE_VARS)
	$(MAKE) -C json      lib $(MAKE_VARS)
	$(MAKE) -C json_pull lib $(MAKE_VARS)
	$(MAKE) -C crypto    lib $(MAKE_VARS)
	$(MAKE) -C base      lib $(MAKE_VARS)
	$(MAKE) -C cbor      lib $(MAKE_VARS)
	$(MAKE) -C protobuf  lib $(MAKE_VARS)
	$(MAKE) -C asn1      lib $(MAKE_VARS)
	$(MAKE) -C http1     lib $(MAKE_VARS)
	$(MAKE) -C dns       lib $(MAKE_VARS)
	$(MAKE) -C utf8      lib $(MAKE_VARS)
	$(MAKE) -C uri       lib $(MAKE_VARS)
	$(MAKE) -C regex     lib $(MAKE_VARS)
	$(MAKE) -C csv       lib $(MAKE_VARS)
	$(MAKE) -C hash      lib $(MAKE_VARS)
	$(MAKE) -C archive   lib $(MAKE_VARS)
	$(MAKE) -C qoi       lib $(MAKE_VARS)
	$(MAKE) -C gif       lib $(MAKE_VARS)
	$(MAKE) -C bmp       lib $(MAKE_VARS)
	$(MAKE) -C snappy    lib $(MAKE_VARS)
	$(MAKE) -C msgpack   lib $(MAKE_VARS)
	$(MAKE) -C elf       lib $(MAKE_VARS)
	$(MAKE) -C time      lib $(MAKE_VARS)
	$(MAKE) -C net       lib $(MAKE_VARS)
	$(MAKE) -C toml      lib $(MAKE_VARS)
	$(MAKE) -C collections lib $(MAKE_VARS)
	$(MAKE) -C websocket lib $(MAKE_VARS)
	$(MAKE) -C uuid      lib $(MAKE_VARS)
	$(MAKE) -C wasm_bin  lib $(MAKE_VARS)
	$(MAKE) -C semver    lib $(MAKE_VARS)
	$(MAKE) -C hpack     lib $(MAKE_VARS)
	$(MAKE) -C ini       lib $(MAKE_VARS)
	$(MAKE) -C wav       lib $(MAKE_VARS)
	$(MAKE) -C flac      lib $(MAKE_VARS)
	$(MAKE) -C mp3       lib $(MAKE_VARS)
	$(MAKE) -C zip       lib $(MAKE_VARS)
	$(MAKE) -C bech32    lib $(MAKE_VARS)
	$(MAKE) -C ogg       lib $(MAKE_VARS)
	$(MAKE) -C vorbis    lib $(MAKE_VARS)
	$(MAKE) -C webp      lib $(MAKE_VARS)
	$(MAKE) -C jpeg      lib $(MAKE_VARS)
	$(MAKE) -C bdelta    lib $(MAKE_VARS)

test:
	$(MAKE) -C decimal   test $(MAKE_VARS)
	$(MAKE) -C lz4       test $(MAKE_VARS)
	$(MAKE) -C zlib      test $(MAKE_VARS)
	$(MAKE) -C png       test $(MAKE_VARS)
	$(MAKE) -C json      test $(MAKE_VARS)
	$(MAKE) -C json_pull test $(MAKE_VARS)
	$(MAKE) -C crypto    test $(MAKE_VARS)
	$(MAKE) -C base      test $(MAKE_VARS)
	$(MAKE) -C cbor      test $(MAKE_VARS)
	$(MAKE) -C protobuf  test $(MAKE_VARS)
	$(MAKE) -C asn1      test $(MAKE_VARS)
	$(MAKE) -C http1     test $(MAKE_VARS)
	$(MAKE) -C dns       test $(MAKE_VARS)
	$(MAKE) -C utf8      test $(MAKE_VARS)
	$(MAKE) -C uri       test $(MAKE_VARS)
	$(MAKE) -C regex     test $(MAKE_VARS)
	$(MAKE) -C csv       test $(MAKE_VARS)
	$(MAKE) -C hash      test $(MAKE_VARS)
	$(MAKE) -C archive   test $(MAKE_VARS)
	$(MAKE) -C qoi       test $(MAKE_VARS)
	$(MAKE) -C gif       test $(MAKE_VARS)
	$(MAKE) -C bmp       test $(MAKE_VARS)
	$(MAKE) -C snappy    test $(MAKE_VARS)
	$(MAKE) -C msgpack   test $(MAKE_VARS)
	$(MAKE) -C elf       test $(MAKE_VARS)
	$(MAKE) -C time      test $(MAKE_VARS)
	$(MAKE) -C net       test $(MAKE_VARS)
	$(MAKE) -C toml      test $(MAKE_VARS)
	$(MAKE) -C collections test $(MAKE_VARS)
	$(MAKE) -C websocket test $(MAKE_VARS)
	$(MAKE) -C uuid      test $(MAKE_VARS)
	$(MAKE) -C wasm_bin  test $(MAKE_VARS)
	$(MAKE) -C semver    test $(MAKE_VARS)
	$(MAKE) -C hpack     test $(MAKE_VARS)
	$(MAKE) -C ini       test $(MAKE_VARS)
	$(MAKE) -C wav       test $(MAKE_VARS)
	$(MAKE) -C flac      test $(MAKE_VARS)
	$(MAKE) -C mp3       test $(MAKE_VARS)
	$(MAKE) -C zip       test $(MAKE_VARS)
	$(MAKE) -C bech32    test $(MAKE_VARS)
	$(MAKE) -C ogg       test $(MAKE_VARS)
	$(MAKE) -C vorbis    test $(MAKE_VARS)
	$(MAKE) -C webp      test $(MAKE_VARS)
	$(MAKE) -C jpeg      test $(MAKE_VARS)
	$(MAKE) -C bdelta    test $(MAKE_VARS)

check: test

bench:
	$(MAKE) -C png bench $(MAKE_VARS)
	$(MAKE) -C crypto bench $(MAKE_VARS)

clean:
	$(MAKE) -C bdelta    clean
	$(MAKE) -C jpeg      clean
	$(MAKE) -C webp      clean
	$(MAKE) -C vorbis    clean
	$(MAKE) -C ogg       clean
	$(MAKE) -C bech32    clean
	$(MAKE) -C zip       clean
	$(MAKE) -C mp3       clean
	$(MAKE) -C flac      clean
	$(MAKE) -C wav       clean
	$(MAKE) -C ini       clean
	$(MAKE) -C hpack     clean
	$(MAKE) -C semver    clean
	$(MAKE) -C wasm_bin  clean
	$(MAKE) -C uuid      clean
	$(MAKE) -C websocket clean
	$(MAKE) -C collections clean
	$(MAKE) -C toml      clean
	$(MAKE) -C net       clean
	$(MAKE) -C time      clean
	$(MAKE) -C elf       clean
	$(MAKE) -C msgpack   clean
	$(MAKE) -C snappy    clean
	$(MAKE) -C bmp       clean
	$(MAKE) -C gif       clean
	$(MAKE) -C qoi       clean
	$(MAKE) -C archive   clean
	$(MAKE) -C hash      clean
	$(MAKE) -C csv       clean
	$(MAKE) -C regex     clean
	$(MAKE) -C uri       clean
	$(MAKE) -C utf8      clean
	$(MAKE) -C dns       clean
	$(MAKE) -C http1     clean
	$(MAKE) -C asn1      clean
	$(MAKE) -C protobuf  clean
	$(MAKE) -C cbor      clean
	$(MAKE) -C base      clean
	$(MAKE) -C crypto    clean
	$(MAKE) -C json_pull clean
	$(MAKE) -C json      clean
	$(MAKE) -C png       clean
	$(MAKE) -C zlib      clean
	$(MAKE) -C lz4       clean
	$(MAKE) -C decimal   clean

help:
	@echo "rhenium-lang/libs targets:"
	@echo "  make lib    - Build & certify all 45 verified libraries (74 modules)"
	@echo "  make check  - Build, verify kernel-only .rhcert proofs, and run all test suites"
	@echo "  make test   - Alias for make check"
	@echo "  make bench  - Run SIMD-accelerated Rhenium benchmarks (png vs libpng/zlib and crypto vs OpenSSL)"
	@echo "  make clean  - Remove all build artifacts"
	@echo ""
	@echo "Overrides: RHENIUM_ROOT=... RHENIUMC=... RHENIUM_VERIFY_CERT=... CC=... AR=... RHN_FLAGS=... CFLAGS=..."
