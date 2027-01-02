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

BUILD_DIR ?= build
IFACE_DIR ?= ifaces

RHN_FLAGS ?= -O2 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra -Werror

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)|ZLIB_DIR=$(abspath $(ZLIB_DIR))|ZLIB_BUILD_DIR=$(abspath $(ZLIB_BUILD_DIR))|ZLIB_IFACE_DIR=$(abspath $(ZLIB_IFACE_DIR))

OBJS    := $(BUILD_DIR)/gzip.o $(BUILD_DIR)/tar.o
CERTS   := $(BUILD_DIR)/gzip.rhcert $(BUILD_DIR)/tar.rhcert
IFACES  := $(IFACE_DIR)/archive.gzip.rhi $(IFACE_DIR)/archive.tar.rhi
HEADERS := $(BUILD_DIR)/gzip.h $(BUILD_DIR)/tar.h
LIB     := $(BUILD_DIR)/librhenium_archive.a

all: lib

zlib-deps:
	@if [ ! -f "$(ZLIB_LIB)" ] || [ ! -f "$(ZLIB_IFACE_DIR)/zlib.checksum.rhi" ] || \
	    [ ! -f "$(ZLIB_IFACE_DIR)/zlib.inflate_v2.rhi" ] || [ ! -f "$(ZLIB_IFACE_DIR)/zlib.deflate_v2.rhi" ]; then \
		$(MAKE) -C "$(ZLIB_DIR)" lib \
			RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
			CC="$(CC)" AR="$(AR)" CFLAGS="$(CFLAGS)" \
			BUILD_DIR="$(abspath $(ZLIB_BUILD_DIR))" IFACE_DIR="$(abspath $(ZLIB_IFACE_DIR))"; \
	fi

ifeq ($(filter clean,$(MAKECMDGOALS)),)
_CONFIG_SYNC := $(shell mkdir -p "$(BUILD_DIR)" && (printf '%s\n' '$(CONFIG_SIG)' | cmp -s - "$(CONFIG_STAMP)" 2>/dev/null || printf '%s\n' '$(CONFIG_SIG)' > "$(CONFIG_STAMP)"))
ifneq ($(.SHELLSTATUS),0)
$(error Failed to synchronize build configuration stamp $(CONFIG_STAMP))
endif
endif

$(CONFIG_STAMP):
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	@printf '%s\n' '$(CONFIG_SIG)' > "$@"

$(BUILD_DIR)/gzip.o $(BUILD_DIR)/gzip.h $(BUILD_DIR)/gzip.rhcert $(IFACE_DIR)/archive.gzip.rhi &: gzip.rhn $(ZLIB_IFACES) $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" -I "$(ZLIB_IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/archive.gzip.rhi" \
		--emit-certificate="$(BUILD_DIR)/gzip.rhcert" \
		--emit-header="$(BUILD_DIR)/gzip.h" \
		--emit-obj="$(BUILD_DIR)/gzip.o"

$(BUILD_DIR)/tar.o $(BUILD_DIR)/tar.h $(BUILD_DIR)/tar.rhcert $(IFACE_DIR)/archive.tar.rhi &: tar.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/archive.tar.rhi" \
		--emit-certificate="$(BUILD_DIR)/tar.rhcert" \
		--emit-header="$(BUILD_DIR)/tar.h" \
		--emit-obj="$(BUILD_DIR)/tar.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

.PHONY: _verify-local
_verify-local: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

verify: zlib-deps
	@$(MAKE) _verify-local RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		ZLIB_DIR="$(ZLIB_DIR)" ZLIB_BUILD_DIR="$(ZLIB_BUILD_DIR)" ZLIB_IFACE_DIR="$(ZLIB_IFACE_DIR)"

lib: zlib-deps
	$(MAKE) $(LIB) $(IFACES) $(HEADERS) _verify-local \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		ZLIB_DIR="$(ZLIB_DIR)" ZLIB_BUILD_DIR="$(ZLIB_BUILD_DIR)" ZLIB_IFACE_DIR="$(ZLIB_IFACE_DIR)"

$(BUILD_DIR)/test_archive: test/test_archive.c $(LIB) $(ZLIB_LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" "$(ZLIB_LIB)" -lz -o "$@"

test-rhenium-clients: $(IFACES) $(ZLIB_IFACES)
	"$(RHENIUMC)" test/pos_archive_clients.rhn --check --minimal-tcb -I "$(IFACE_DIR)" -I "$(ZLIB_IFACE_DIR)"
	@echo "PASS: native Rhenium archive client contracts compose cleanly under --minimal-tcb"

test: lib
	$(MAKE) test-rhenium-clients $(BUILD_DIR)/test_archive \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		ZLIB_DIR="$(ZLIB_DIR)" ZLIB_BUILD_DIR="$(ZLIB_BUILD_DIR)" ZLIB_IFACE_DIR="$(ZLIB_IFACE_DIR)"
	"$(RUN_DIR)/test_archive"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
