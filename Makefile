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
	$(MAKE) -C json_pull lib $(MAKE_VARS)
	$(MAKE) -C crypto    lib $(MAKE_VARS)

test:
	$(MAKE) -C decimal   test $(MAKE_VARS)
	$(MAKE) -C lz4       test $(MAKE_VARS)
	$(MAKE) -C zlib      test $(MAKE_VARS)
	$(MAKE) -C png       test $(MAKE_VARS)
	$(MAKE) -C json_pull test $(MAKE_VARS)
	$(MAKE) -C crypto    test $(MAKE_VARS)

check: test

bench:
	$(MAKE) -C png bench $(MAKE_VARS)
	$(MAKE) -C crypto bench $(MAKE_VARS)

clean:
	$(MAKE) -C crypto    clean
	$(MAKE) -C json_pull clean
	$(MAKE) -C png       clean
	$(MAKE) -C zlib      clean
	$(MAKE) -C lz4       clean
	$(MAKE) -C decimal   clean

help:
	@echo "rhenium-lang/libs targets:"
	@echo "  make lib    - Build & certify verified decimal, lz4, zlib (v1+v2), png, json_pull, and crypto libraries"
	@echo "  make check  - Build, verify .rhcert v5 proofs (--minimal-tcb), and run cross-verification suites"
	@echo "  make test   - Alias for make check"
	@echo "  make bench  - Run SIMD-accelerated Rhenium benchmarks (png vs libpng/zlib and crypto vs OpenSSL)"
	@echo "  make clean  - Remove all build artifacts"
	@echo ""
	@echo "Overrides: RHENIUM_ROOT=... RHENIUMC=... RHENIUM_VERIFY_CERT=... CC=... AR=... RHN_FLAGS=... CFLAGS=..."
