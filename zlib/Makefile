# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check test clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar

BUILD_DIR ?= build
IFACE_DIR ?= ifaces

RHN_FLAGS ?= -O2 -g --mcpu=generic --no-abort-alloc --verify-translation
CFLAGS    ?= -O2 -Wall -Wextra

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)

OBJS    := $(BUILD_DIR)/zlib_checksum.o $(BUILD_DIR)/zlib_inflate.o $(BUILD_DIR)/zlib_deflate.o
CERTS   := $(BUILD_DIR)/zlib_checksum.rhcert $(BUILD_DIR)/zlib_inflate.rhcert $(BUILD_DIR)/zlib_deflate.rhcert
IFACES  := $(IFACE_DIR)/zlib.checksum.rhi $(IFACE_DIR)/zlib.inflate.rhi $(IFACE_DIR)/zlib.deflate.rhi
HEADERS := $(BUILD_DIR)/zlib_checksum.h $(BUILD_DIR)/zlib_inflate.h $(BUILD_DIR)/zlib_deflate.h
LIB     := $(BUILD_DIR)/librhenium_zlib.a

all: lib

ifeq ($(filter clean,$(MAKECMDGOALS)),)
_CONFIG_SYNC := $(shell mkdir -p "$(BUILD_DIR)" && (printf '%s\n' '$(CONFIG_SIG)' | cmp -s - "$(CONFIG_STAMP)" 2>/dev/null || printf '%s\n' '$(CONFIG_SIG)' > "$(CONFIG_STAMP)"))
endif

$(CONFIG_STAMP):
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	@printf '%s\n' '$(CONFIG_SIG)' > "$@"

$(BUILD_DIR)/zlib_checksum.stamp: zlib_checksum.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/zlib.checksum.rhi" \
		--emit-certificate="$(BUILD_DIR)/zlib_checksum.rhcert" \
		--emit-header="$(BUILD_DIR)/zlib_checksum.h" \
		--emit-obj="$(BUILD_DIR)/zlib_checksum.o"
	@touch "$@"

$(BUILD_DIR)/zlib_checksum.o $(BUILD_DIR)/zlib_checksum.h $(BUILD_DIR)/zlib_checksum.rhcert $(IFACE_DIR)/zlib.checksum.rhi: $(BUILD_DIR)/zlib_checksum.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(BUILD_DIR)/zlib_inflate.stamp: zlib_inflate.rhn $(IFACE_DIR)/zlib.checksum.rhi $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/zlib.inflate.rhi" \
		--emit-certificate="$(BUILD_DIR)/zlib_inflate.rhcert" \
		--emit-header="$(BUILD_DIR)/zlib_inflate.h" \
		--emit-obj="$(BUILD_DIR)/zlib_inflate.o"
	@touch "$@"

$(BUILD_DIR)/zlib_inflate.o $(BUILD_DIR)/zlib_inflate.h $(BUILD_DIR)/zlib_inflate.rhcert $(IFACE_DIR)/zlib.inflate.rhi: $(BUILD_DIR)/zlib_inflate.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(BUILD_DIR)/zlib_deflate.stamp: zlib_deflate.rhn $(IFACE_DIR)/zlib.checksum.rhi $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/zlib.deflate.rhi" \
		--emit-certificate="$(BUILD_DIR)/zlib_deflate.rhcert" \
		--emit-header="$(BUILD_DIR)/zlib_deflate.h" \
		--emit-obj="$(BUILD_DIR)/zlib_deflate.o"
	@touch "$@"

$(BUILD_DIR)/zlib_deflate.o $(BUILD_DIR)/zlib_deflate.h $(BUILD_DIR)/zlib_deflate.rhcert $(IFACE_DIR)/zlib.deflate.rhi: $(BUILD_DIR)/zlib_deflate.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c..."; \
		"$(RHENIUM_VERIFY_CERT)" "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_zlib: test/test_zlib.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -lz -o "$@"

test: lib $(BUILD_DIR)/test_zlib
	"$(RUN_DIR)/test_zlib" zlib_deflate.rhn

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
