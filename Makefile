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
	$(MAKE) -C zlib lib $(MAKE_VARS)
	$(MAKE) -C png  lib $(MAKE_VARS)

test:
	$(MAKE) -C zlib test $(MAKE_VARS)
	$(MAKE) -C png  test $(MAKE_VARS)

check: test

bench:
	$(MAKE) -C png bench $(MAKE_VARS)

clean:
	$(MAKE) -C png  clean
	$(MAKE) -C zlib clean

help:
	@echo "rhenium-lang/libs targets:"
	@echo "  make lib    - Build & certify verified zlib and png static libraries + .rhi interfaces"
	@echo "  make check  - Build, verify .rhcert v5 proofs, and run zlib & png cross-verification suites"
	@echo "  make test   - Alias for make check"
	@echo "  make bench  - Run SIMD-accelerated Rhenium vs. system C libpng/zlib benchmark"
	@echo "  make clean  - Remove all build artifacts"
	@echo ""
	@echo "Overrides: RHENIUM_ROOT=... RHENIUMC=... RHENIUM_VERIFY_CERT=... CC=... AR=... RHN_FLAGS=... CFLAGS=..."
