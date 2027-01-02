# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
ifeq ($(filter 4.3,$(firstword $(sort 4.3 $(MAKE_VERSION)))),)
$(error GNU Make 4.3 or later is required for grouped targets (&:); found $(MAKE_VERSION))
endif
.NOTPARALLEL:
.DELETE_ON_ERROR:
.PHONY: all deps lib verify _verify-local check test _test-local test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar
NM                  ?= nm

RHENIUMC_DEP            := $(if $(findstring /,$(RHENIUMC)),$(abspath $(RHENIUMC)),$(RHENIUMC))
RHENIUM_VERIFY_CERT_DEP := $(if $(findstring /,$(RHENIUM_VERIFY_CERT)),$(abspath $(RHENIUM_VERIFY_CERT)),$(RHENIUM_VERIFY_CERT))

HASH_DIR       ?= ../hash
HASH_BUILD_DIR ?= $(HASH_DIR)/build
HASH_IFACE_DIR ?= $(HASH_DIR)/ifaces
HASH_LIB       := $(HASH_BUILD_DIR)/librhenium_hash.a
HASH_IFACE     := $(HASH_IFACE_DIR)/hash.xxh64.rhi

LZ4_DIR       ?= ../lz4
LZ4_BUILD_DIR ?= $(LZ4_DIR)/build
LZ4_IFACE_DIR ?= $(LZ4_DIR)/ifaces
LZ4_LIB       := $(LZ4_BUILD_DIR)/librhenium_lz4.a
LZ4_IFACE     := $(LZ4_IFACE_DIR)/lz4.block.rhi

BUILD_DIR ?= build
IFACE_DIR ?= ifaces

RHN_FLAGS ?= -O3 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra -Werror

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

ifeq ($(filter clean,$(MAKECMDGOALS)),)
RHENIUMC_VER := $(shell "$(RHENIUMC)" --version 2>/dev/null | head -n 1 || echo unknown)
else
RHENIUMC_VER := clean
endif

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|VER=$(RHENIUMC_VER)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)|HASH_DIR=$(abspath $(HASH_DIR))|HASH_BUILD_DIR=$(abspath $(HASH_BUILD_DIR))|HASH_IFACE_DIR=$(abspath $(HASH_IFACE_DIR))|LZ4_DIR=$(abspath $(LZ4_DIR))|LZ4_BUILD_DIR=$(abspath $(LZ4_BUILD_DIR))|LZ4_IFACE_DIR=$(abspath $(LZ4_IFACE_DIR))

OBJS    := $(BUILD_DIR)/bdelta_range.o $(BUILD_DIR)/bdelta_codec.o
CERTS   := $(BUILD_DIR)/bdelta_range.rhcert $(BUILD_DIR)/bdelta_codec.rhcert
IFACES  := $(IFACE_DIR)/bdelta.range.rhi $(IFACE_DIR)/bdelta.codec.rhi
HEADERS := $(BUILD_DIR)/bdelta_range.h $(BUILD_DIR)/bdelta_codec.h
LIB     := $(BUILD_DIR)/librhenium_bdelta.a

DEP_VARS := RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
	CC="$(CC)" AR="$(AR)" NM="$(NM)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
	BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
	HASH_DIR="$(HASH_DIR)" HASH_BUILD_DIR="$(HASH_BUILD_DIR)" HASH_IFACE_DIR="$(HASH_IFACE_DIR)" \
	LZ4_DIR="$(LZ4_DIR)" LZ4_BUILD_DIR="$(LZ4_BUILD_DIR)" LZ4_IFACE_DIR="$(LZ4_IFACE_DIR)"

all: lib

deps:
	@$(MAKE) -C "$(HASH_DIR)" lib \
		RHENIUMC="$(RHENIUMC_DEP)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT_DEP)" \
		CC="$(CC)" AR="$(AR)" \
		BUILD_DIR="$(abspath $(HASH_BUILD_DIR))" IFACE_DIR="$(abspath $(HASH_IFACE_DIR))"
	@$(MAKE) -C "$(LZ4_DIR)" lib \
		RHENIUMC="$(RHENIUMC_DEP)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT_DEP)" \
		CC="$(CC)" AR="$(AR)" \
		BUILD_DIR="$(abspath $(LZ4_BUILD_DIR))" IFACE_DIR="$(abspath $(LZ4_IFACE_DIR))"

ifeq ($(filter clean,$(MAKECMDGOALS)),)
_CONFIG_SYNC := $(shell mkdir -p "$(BUILD_DIR)" && (printf '%s\n' '$(CONFIG_SIG)' | cmp -s - "$(CONFIG_STAMP)" 2>/dev/null || printf '%s\n' '$(CONFIG_SIG)' > "$(CONFIG_STAMP)"))
ifneq ($(.SHELLSTATUS),0)
$(error Failed to synchronize build configuration stamp $(CONFIG_STAMP))
endif
endif

$(CONFIG_STAMP):
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	@printf '%s\n' '$(CONFIG_SIG)' > "$@"

$(BUILD_DIR)/bdelta_range.o $(BUILD_DIR)/bdelta_range.h $(BUILD_DIR)/bdelta_range.rhcert $(IFACE_DIR)/bdelta.range.rhi &: bdelta_range.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/bdelta.range.rhi" \
		--emit-certificate="$(BUILD_DIR)/bdelta_range.rhcert" \
		--emit-header="$(BUILD_DIR)/bdelta_range.h" \
		--emit-obj="$(BUILD_DIR)/bdelta_range.o"

$(BUILD_DIR)/bdelta_codec.o $(BUILD_DIR)/bdelta_codec.h $(BUILD_DIR)/bdelta_codec.rhcert $(IFACE_DIR)/bdelta.codec.rhi &: bdelta_codec.rhn $(IFACE_DIR)/bdelta.range.rhi $(HASH_IFACE) $(LZ4_IFACE) $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" -I "$(HASH_IFACE_DIR)" -I "$(LZ4_IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/bdelta.codec.rhi" \
		--emit-certificate="$(BUILD_DIR)/bdelta_codec.rhcert" \
		--emit-header="$(BUILD_DIR)/bdelta_codec.h" \
		--emit-obj="$(BUILD_DIR)/bdelta_codec.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

_verify-local: $(CERTS) $(OBJS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done
	@syms=$$("$(NM)" -u "$(BUILD_DIR)/bdelta_range.o") || exit 1; \
	rc=0; \
	extra=$$(printf '%s\n' "$$syms" | grep -vE '^[[:space:]]*$$|^([[:space:]]*U)?[[:space:]]*_?(memcpy|memset)$$') || rc=$$?; \
	if [ "$$rc" -gt 1 ]; then \
		echo "FAIL: grep failed (exit $$rc) while checking bdelta_range.o external symbols" >&2; \
		exit 1; \
	fi; \
	if [ -n "$$extra" ]; then \
		echo "FAIL: unexpected undefined external symbols in bdelta_range.o:" >&2; \
		printf '%s\n' "$$extra" >&2; \
		exit 1; \
	fi
	@syms=$$("$(NM)" -u "$(BUILD_DIR)/bdelta_codec.o") || exit 1; \
	rc=0; \
	extra=$$(printf '%s\n' "$$syms" | grep -vE '^[[:space:]]*$$|^([[:space:]]*U)?[[:space:]]*_?(__rhn_4hash5xxh64__[A-Za-z0-9_]+|__rhn_3lz45block__[A-Za-z0-9_]+|__rhn_6bdelta5range__[A-Za-z0-9_]+|memcpy|memset)$$') || rc=$$?; \
	if [ "$$rc" -gt 1 ]; then \
		echo "FAIL: grep failed (exit $$rc) while checking bdelta_codec.o external symbols" >&2; \
		exit 1; \
	fi; \
	if [ -n "$$extra" ]; then \
		echo "FAIL: unexpected undefined external symbols in bdelta_codec.o:" >&2; \
		printf '%s\n' "$$extra" >&2; \
		exit 1; \
	fi

verify: deps
	@$(MAKE) _verify-local $(DEP_VARS)

lib: deps
	$(MAKE) $(LIB) $(IFACES) $(HEADERS) _verify-local $(DEP_VARS)

test-rhenium-clients: deps
	$(MAKE) $(IFACES) $(DEP_VARS)
	"$(RHENIUMC)" test/pos_bdelta_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)" -I "$(HASH_IFACE_DIR)" -I "$(LZ4_IFACE_DIR)"
	@echo "PASS: native Rhenium bdelta.range + bdelta.codec client contracts compose cleanly under --minimal-tcb"

$(BUILD_DIR)/test_bdelta: test/test_bdelta.c $(LIB) $(HASH_LIB) $(LZ4_LIB) $(HEADERS) $(CONFIG_STAMP)
	$(CC) $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" "$(LZ4_LIB)" "$(HASH_LIB)" -o "$@"

_test-local: $(BUILD_DIR)/test_bdelta
	"$(RHENIUMC)" test/pos_bdelta_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)" -I "$(HASH_IFACE_DIR)" -I "$(LZ4_IFACE_DIR)"
	@echo "PASS: native Rhenium bdelta.range + bdelta.codec client contracts compose cleanly under --minimal-tcb"
	"$(RUN_DIR)/test_bdelta"

test: lib
	$(MAKE) _test-local $(DEP_VARS)

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
