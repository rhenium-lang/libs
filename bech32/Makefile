# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
ifeq ($(filter 4.3,$(firstword $(sort 4.3 $(MAKE_VERSION)))),)
$(error GNU Make 4.3 or later is required for grouped targets (&:); found $(MAKE_VERSION))
endif
.DELETE_ON_ERROR:
.PHONY: all crypto-deps lib verify _verify-local check test _test-local test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar
NM                  ?= nm

RHENIUMC_DEP            := $(if $(findstring /,$(RHENIUMC)),$(abspath $(RHENIUMC)),$(RHENIUMC))
RHENIUM_VERIFY_CERT_DEP := $(if $(findstring /,$(RHENIUM_VERIFY_CERT)),$(abspath $(RHENIUM_VERIFY_CERT)),$(RHENIUM_VERIFY_CERT))

CRYPTO_DIR       ?= ../crypto
CRYPTO_BUILD_DIR ?= $(CRYPTO_DIR)/build
CRYPTO_IFACE_DIR ?= $(CRYPTO_DIR)/ifaces
CRYPTO_LIB       := $(CRYPTO_BUILD_DIR)/librhenium_crypto.a
CRYPTO_IFACE     := $(CRYPTO_IFACE_DIR)/crypto.sha256.rhi

BUILD_DIR ?= build
IFACE_DIR ?= ifaces

RHN_FLAGS ?= -O2 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra -Werror

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)|CRYPTO_DIR=$(abspath $(CRYPTO_DIR))|CRYPTO_BUILD_DIR=$(abspath $(CRYPTO_BUILD_DIR))|CRYPTO_IFACE_DIR=$(abspath $(CRYPTO_IFACE_DIR))

OBJS    := $(BUILD_DIR)/bech32_codec.o
CERTS   := $(BUILD_DIR)/bech32_codec.rhcert
IFACES  := $(IFACE_DIR)/bech32.codec.rhi
HEADERS := $(BUILD_DIR)/bech32_codec.h
LIB     := $(BUILD_DIR)/librhenium_bech32.a

all: lib

crypto-deps:
	@if [ ! -f "$(CRYPTO_LIB)" ] || [ ! -f "$(CRYPTO_IFACE)" ]; then \
		$(MAKE) -C "$(CRYPTO_DIR)" lib \
			RHENIUMC="$(RHENIUMC_DEP)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT_DEP)" \
			CC="$(CC)" AR="$(AR)" \
			BUILD_DIR="$(abspath $(CRYPTO_BUILD_DIR))" IFACE_DIR="$(abspath $(CRYPTO_IFACE_DIR))"; \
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

$(BUILD_DIR)/bech32_codec.o $(BUILD_DIR)/bech32_codec.h $(BUILD_DIR)/bech32_codec.rhcert $(IFACE_DIR)/bech32.codec.rhi &: bech32_codec.rhn $(CRYPTO_IFACE) $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" -I "$(CRYPTO_IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/bech32.codec.rhi" \
		--emit-certificate="$(BUILD_DIR)/bech32_codec.rhcert" \
		--emit-header="$(BUILD_DIR)/bech32_codec.h" \
		--emit-obj="$(BUILD_DIR)/bech32_codec.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

_verify-local: $(CERTS) $(OBJS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done
	@syms=$$("$(NM)" -u "$(BUILD_DIR)/bech32_codec.o") || exit 1; \
	rc=0; \
	extra=$$(printf '%s\n' "$$syms" | grep -vE '^[[:space:]]*$$|^[[:space:]]*U[[:space:]]+_?(__rhn_6crypto6sha256__sha256|memcpy|memset)$$') || rc=$$?; \
	if [ "$$rc" -gt 1 ]; then \
		echo "FAIL: grep failed (exit $$rc) while checking external symbols" >&2; \
		exit 1; \
	fi; \
	if [ -n "$$extra" ]; then \
		echo "FAIL: unexpected undefined external symbols in bech32_codec.o:" >&2; \
		printf '%s\n' "$$extra" >&2; \
		exit 1; \
	fi

verify: crypto-deps
	@$(MAKE) _verify-local RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" NM="$(NM)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		CRYPTO_DIR="$(CRYPTO_DIR)" CRYPTO_BUILD_DIR="$(CRYPTO_BUILD_DIR)" CRYPTO_IFACE_DIR="$(CRYPTO_IFACE_DIR)"

lib: crypto-deps
	$(MAKE) $(LIB) $(IFACES) $(HEADERS) _verify-local \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" NM="$(NM)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		CRYPTO_DIR="$(CRYPTO_DIR)" CRYPTO_BUILD_DIR="$(CRYPTO_BUILD_DIR)" CRYPTO_IFACE_DIR="$(CRYPTO_IFACE_DIR)"

test-rhenium-clients: crypto-deps
	$(MAKE) $(IFACES) \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" NM="$(NM)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		CRYPTO_DIR="$(CRYPTO_DIR)" CRYPTO_BUILD_DIR="$(CRYPTO_BUILD_DIR)" CRYPTO_IFACE_DIR="$(CRYPTO_IFACE_DIR)"
	"$(RHENIUMC)" test/pos_bech32_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)" -I "$(CRYPTO_IFACE_DIR)"
	@echo "PASS: native Rhenium bech32.codec client contracts compose cleanly under --minimal-tcb"

$(BUILD_DIR)/test_bech32: test/test_bech32.c $(LIB) $(CRYPTO_LIB) $(HEADERS) $(CONFIG_STAMP)
	$(CC) $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" "$(CRYPTO_LIB)" -o "$@"

_test-local: $(BUILD_DIR)/test_bech32
	"$(RHENIUMC)" test/pos_bech32_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)" -I "$(CRYPTO_IFACE_DIR)"
	@echo "PASS: native Rhenium bech32.codec client contracts compose cleanly under --minimal-tcb"
	"$(RUN_DIR)/test_bech32"

test: lib
	$(MAKE) _test-local \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" NM="$(NM)" RHN_FLAGS="$(RHN_FLAGS)" CFLAGS="$(CFLAGS)" \
		BUILD_DIR="$(BUILD_DIR)" IFACE_DIR="$(IFACE_DIR)" \
		CRYPTO_DIR="$(CRYPTO_DIR)" CRYPTO_BUILD_DIR="$(CRYPTO_BUILD_DIR)" CRYPTO_IFACE_DIR="$(CRYPTO_IFACE_DIR)"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
