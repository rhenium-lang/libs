# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all zlib-deps lib verify check test test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar

ZLIB_DIR       ?= ../zlib
ZLIB_BUILD_DIR ?= $(ZLIB_DIR)/build
ZLIB_IFACE_DIR ?= $(ZLIB_DIR)/ifaces
ZLIB_LIB       := $(ZLIB_BUILD_DIR)/librhenium_zlib.a
ZLIB_IFACES    := $(ZLIB_IFACE_DIR)/zlib.checksum.rhi $(ZLIB_IFACE_DIR)/zlib.inflate_v2.rhi $(ZLIB_IFACE_DIR)/zlib.deflate_v2.rhi
ZLIB_HEADERS   := $(ZLIB_BUILD_DIR)/zlib_checksum.h $(ZLIB_BUILD_DIR)/zlib_inflate_v2.h $(ZLIB_BUILD_DIR)/zlib_deflate_v2.h

BUILD_DIR   ?= build
IFACE_DIR   ?= ifaces
ZIP_SAMPLES ?=

RHN_FLAGS ?= -O2 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra -Werror

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHENIUM_VERIFY_CERT=$(RHENIUM_VERIFY_CERT)|AR=$(AR)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)|ZLIB_DIR=$(abspath $(ZLIB_DIR))|ZLIB_BUILD_DIR=$(abspath $(ZLIB_BUILD_DIR))|ZLIB_IFACE_DIR=$(abspath $(ZLIB_IFACE_DIR))

OBJS         := $(BUILD_DIR)/zip_reader.o
CERTS        := $(BUILD_DIR)/zip_reader.rhcert
IFACES       := $(IFACE_DIR)/zip.reader.rhi
HEADERS      := $(BUILD_DIR)/zip_reader.h
VERIFY_STAMP := $(BUILD_DIR)/zip_reader.verified
LIB          := $(BUILD_DIR)/librhenium_zip.a

all: lib

zlib-deps:
	$(MAKE) -C "$(ZLIB_DIR)" lib \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" \
		BUILD_DIR="$(abspath $(ZLIB_BUILD_DIR))" IFACE_DIR="$(abspath $(ZLIB_IFACE_DIR))"

ifeq ($(filter clean,$(MAKECMDGOALS)),)
_CONFIG_SYNC := $(shell mkdir -p "$(BUILD_DIR)" && (printf '%s\n' '$(CONFIG_SIG)' | cmp -s - "$(CONFIG_STAMP)" 2>/dev/null || printf '%s\n' '$(CONFIG_SIG)' > "$(CONFIG_STAMP)"))
ifneq ($(.SHELLSTATUS),0)
$(error Failed to synchronize build configuration stamp $(CONFIG_STAMP))
endif
endif

$(CONFIG_STAMP):
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	@printf '%s\n' '$(CONFIG_SIG)' > "$@"

$(BUILD_DIR)/zip_reader.o $(BUILD_DIR)/zip_reader.h $(BUILD_DIR)/zip_reader.rhcert $(IFACE_DIR)/zip.reader.rhi &: zip_reader.rhn $(ZLIB_IFACES) $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" -I "$(ZLIB_IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/zip.reader.rhi" \
		--emit-certificate="$(BUILD_DIR)/zip_reader.rhcert" \
		--emit-header="$(BUILD_DIR)/zip_reader.h" \
		--emit-obj="$(BUILD_DIR)/zip_reader.o"

$(VERIFY_STAMP): $(CERTS) $(OBJS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done
	@if command -v nm >/dev/null 2>&1; then \
		nm -u "$(BUILD_DIR)/zip_reader.o" >/dev/null || { echo "FAIL: nm -u failed on zip_reader.o"; exit 1; }; \
		undef="$$(nm -u "$(BUILD_DIR)/zip_reader.o" | grep -Ev '^[[:space:]]*U[[:space:]]+(__rhn_4zlib8checksum__crc32|__rhn_4zlib10inflate_v2__deflate_decompress_v2_ws|memcpy|memmove|memset)$$')" || true; \
		if [ -n "$$undef" ]; then \
			echo "FAIL: unexpected undefined external symbols in zip_reader.o:"; \
			printf '%s\n' "$$undef"; \
			exit 1; \
		fi; \
	else \
		echo "FAIL: nm not found; cannot verify undefined symbols"; \
		exit 1; \
	fi
	@touch "$@"

$(LIB): $(OBJS) $(VERIFY_STAMP)
	"$(AR)" rcs "$@" $(OBJS)

verify: zlib-deps
	@$(MAKE) $(VERIFY_STAMP) RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		ZLIB_DIR="$(ZLIB_DIR)" ZLIB_BUILD_DIR="$(ZLIB_BUILD_DIR)" ZLIB_IFACE_DIR="$(ZLIB_IFACE_DIR)"

lib: zlib-deps
	$(MAKE) $(LIB) $(IFACES) $(HEADERS) $(VERIFY_STAMP) \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		ZLIB_DIR="$(ZLIB_DIR)" ZLIB_BUILD_DIR="$(ZLIB_BUILD_DIR)" ZLIB_IFACE_DIR="$(ZLIB_IFACE_DIR)"

$(BUILD_DIR)/test_zip: test/test_zip.c zip_defs.h $(LIB) $(ZLIB_LIB) $(HEADERS) $(ZLIB_HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I. -I"$(BUILD_DIR)" -I"$(ZLIB_BUILD_DIR)" "$<" "$(LIB)" "$(ZLIB_LIB)" -o "$@"

test-rhenium-clients: $(IFACES) $(ZLIB_IFACES)
	"$(RHENIUMC)" test/pos_zip_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)" -I "$(ZLIB_IFACE_DIR)"
	@echo "PASS: native Rhenium ZIP client contracts compose cleanly under --minimal-tcb"

test: lib
	$(MAKE) test-rhenium-clients $(BUILD_DIR)/test_zip \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		ZLIB_DIR="$(ZLIB_DIR)" ZLIB_BUILD_DIR="$(ZLIB_BUILD_DIR)" ZLIB_IFACE_DIR="$(ZLIB_IFACE_DIR)"
	"$(RUN_DIR)/test_zip" $(ZIP_SAMPLES)

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
