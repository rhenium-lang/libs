# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all zlib-deps lib verify check test bench clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar

ZLIB_DIR       ?= ../zlib
ZLIB_BUILD_DIR ?= $(ZLIB_DIR)/build
ZLIB_IFACE_DIR ?= $(ZLIB_DIR)/ifaces
ZLIB_LIB       := $(ZLIB_BUILD_DIR)/librhenium_zlib.a
ZLIB_IFACES    := $(ZLIB_IFACE_DIR)/zlib.checksum.rhi $(ZLIB_IFACE_DIR)/zlib.inflate.rhi $(ZLIB_IFACE_DIR)/zlib.deflate.rhi
ZLIB_HEADERS   := $(ZLIB_BUILD_DIR)/zlib_checksum.h $(ZLIB_BUILD_DIR)/zlib_inflate.h $(ZLIB_BUILD_DIR)/zlib_deflate.h

BUILD_DIR ?= build
IFACE_DIR ?= ifaces

RHN_FLAGS ?= -O2 -g --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)|ZLIB_DIR=$(abspath $(ZLIB_DIR))|ZLIB_BUILD_DIR=$(abspath $(ZLIB_BUILD_DIR))|ZLIB_IFACE_DIR=$(abspath $(ZLIB_IFACE_DIR))

OBJS    := $(BUILD_DIR)/png_filters.o $(BUILD_DIR)/png_codec.o
CERTS   := $(BUILD_DIR)/png_filters.rhcert $(BUILD_DIR)/png_codec.rhcert
IFACES  := $(IFACE_DIR)/png.filters.rhi $(IFACE_DIR)/png.codec.rhi
HEADERS := $(BUILD_DIR)/png_filters.h $(BUILD_DIR)/png_codec.h
LIB     := $(BUILD_DIR)/librhenium_png.a

all: lib

zlib-deps:
	$(MAKE) -C "$(ZLIB_DIR)" lib \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(abspath $(ZLIB_BUILD_DIR))" IFACE_DIR="$(abspath $(ZLIB_IFACE_DIR))"

ifeq ($(filter clean,$(MAKECMDGOALS)),)
_CONFIG_SYNC := $(shell mkdir -p "$(BUILD_DIR)" && (printf '%s\n' '$(CONFIG_SIG)' | cmp -s - "$(CONFIG_STAMP)" 2>/dev/null || printf '%s\n' '$(CONFIG_SIG)' > "$(CONFIG_STAMP)"))
endif

$(CONFIG_STAMP):
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	@printf '%s\n' '$(CONFIG_SIG)' > "$@"

$(BUILD_DIR)/png_filters.stamp: png_filters.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" -I "$(ZLIB_IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/png.filters.rhi" \
		--emit-certificate="$(BUILD_DIR)/png_filters.rhcert" \
		--emit-header="$(BUILD_DIR)/png_filters.h" \
		--emit-obj="$(BUILD_DIR)/png_filters.o"
	@touch "$@"

$(BUILD_DIR)/png_filters.o $(BUILD_DIR)/png_filters.h $(BUILD_DIR)/png_filters.rhcert $(IFACE_DIR)/png.filters.rhi: $(BUILD_DIR)/png_filters.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(BUILD_DIR)/png_codec.stamp: png_codec.rhn $(IFACE_DIR)/png.filters.rhi $(ZLIB_IFACES) $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" -I "$(ZLIB_IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/png.codec.rhi" \
		--emit-certificate="$(BUILD_DIR)/png_codec.rhcert" \
		--emit-header="$(BUILD_DIR)/png_codec.h" \
		--emit-obj="$(BUILD_DIR)/png_codec.o"
	@touch "$@"

$(BUILD_DIR)/png_codec.o $(BUILD_DIR)/png_codec.h $(BUILD_DIR)/png_codec.rhcert $(IFACE_DIR)/png.codec.rhi: $(BUILD_DIR)/png_codec.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: zlib-deps
	@$(MAKE) _verify-local RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		ZLIB_DIR="$(ZLIB_DIR)" ZLIB_BUILD_DIR="$(ZLIB_BUILD_DIR)" ZLIB_IFACE_DIR="$(ZLIB_IFACE_DIR)"

.PHONY: _verify-local
_verify-local: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: zlib-deps
	$(MAKE) $(LIB) $(IFACES) $(HEADERS) _verify-local \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		ZLIB_DIR="$(ZLIB_DIR)" ZLIB_BUILD_DIR="$(ZLIB_BUILD_DIR)" ZLIB_IFACE_DIR="$(ZLIB_IFACE_DIR)"

$(BUILD_DIR)/test_png_vs_libpng: test/test_png_vs_libpng.c $(LIB) $(ZLIB_LIB) $(BUILD_DIR)/png_codec.h $(ZLIB_BUILD_DIR)/zlib_checksum.h $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -DTEST_OUT_DIR='"$(BUILD_DIR)/out"' -I"$(BUILD_DIR)" -I"$(ZLIB_BUILD_DIR)" "$<" "$(LIB)" "$(ZLIB_LIB)" -lpng -lz -o "$@"

$(BUILD_DIR)/test_png_cross_arch: test/test_png_cross_arch.c $(LIB) $(ZLIB_LIB) $(BUILD_DIR)/png_codec.h $(ZLIB_HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" -I"$(ZLIB_BUILD_DIR)" "$<" "$(LIB)" "$(ZLIB_LIB)" -o "$@"

$(BUILD_DIR)/bench_png: bench/bench_png.c $(LIB) $(ZLIB_LIB) $(BUILD_DIR)/png_codec.h $(ZLIB_HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" -I"$(ZLIB_BUILD_DIR)" "$<" "$(LIB)" "$(ZLIB_LIB)" -lpng -lz -o "$@"

test: lib
	@mkdir -p "$(BUILD_DIR)/out"
	$(MAKE) $(BUILD_DIR)/test_png_vs_libpng $(BUILD_DIR)/test_png_cross_arch \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		ZLIB_DIR="$(ZLIB_DIR)" ZLIB_BUILD_DIR="$(ZLIB_BUILD_DIR)" ZLIB_IFACE_DIR="$(ZLIB_IFACE_DIR)"
	"$(RUN_DIR)/test_png_vs_libpng"
	"$(RUN_DIR)/test_png_cross_arch"

check: test

bench: lib
	$(MAKE) $(BUILD_DIR)/bench_png \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		ZLIB_DIR="$(ZLIB_DIR)" ZLIB_BUILD_DIR="$(ZLIB_BUILD_DIR)" ZLIB_IFACE_DIR="$(ZLIB_IFACE_DIR)"
	"$(RUN_DIR)/bench_png"

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
