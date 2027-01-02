# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check-symbols check test test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar

BUILD_DIR       ?= build
IFACE_DIR       ?= ifaces
PROOF_CACHE_DIR ?=

RHN_FLAGS ?= -O2 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra -Werror

ifneq ($(strip $(PROOF_CACHE_DIR)),)
  _CACHE_FLAG := --proof-cache-dir="$(PROOF_CACHE_DIR)"
else
  _CACHE_FLAG :=
endif

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)

OBJS    := $(BUILD_DIR)/snappy_codec.o
CERTS   := $(BUILD_DIR)/snappy_codec.rhcert
IFACES  := $(IFACE_DIR)/snappy.codec.rhi
HEADERS := $(BUILD_DIR)/snappy_codec.h
LIB     := $(BUILD_DIR)/librhenium_snappy.a

all: lib

ifeq ($(filter clean,$(MAKECMDGOALS)),)
_CONFIG_SYNC := $(shell mkdir -p "$(BUILD_DIR)" && (printf '%s\n' '$(CONFIG_SIG)' | cmp -s - "$(CONFIG_STAMP)" 2>/dev/null || printf '%s\n' '$(CONFIG_SIG)' > "$(CONFIG_STAMP)"))
ifneq ($(.SHELLSTATUS),0)
$(error Failed to synchronize build configuration stamp $(CONFIG_STAMP))
endif
endif

$(CONFIG_STAMP):
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	@printf '%s\n' '$(CONFIG_SIG)' > "$@"

$(BUILD_DIR)/snappy_codec.o $(BUILD_DIR)/snappy_codec.h $(BUILD_DIR)/snappy_codec.rhcert $(IFACE_DIR)/snappy.codec.rhi &: snappy_codec.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/snappy.codec.rhi" \
		--emit-certificate="$(BUILD_DIR)/snappy_codec.rhcert" \
		--emit-header="$(BUILD_DIR)/snappy_codec.h" \
		--emit-obj="$(BUILD_DIR)/snappy_codec.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_snappy: test/test_snappy.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -ldl -o "$@"

check-symbols: $(OBJS)
	@undef="$$(nm -u $(OBJS))"; \
	if [ -n "$$undef" ]; then \
		echo "FAIL: unexpected undefined external symbols in $(OBJS):"; \
		printf '%s\n' "$$undef"; \
		exit 1; \
	fi
	@echo "PASS: $(OBJS) has zero undefined external symbols (nm -u empty)"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_snappy_clients.rhn --check --minimal-tcb $(_CACHE_FLAG) -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium Snappy client contracts compose cleanly under --minimal-tcb"

test: lib check-symbols test-rhenium-clients $(BUILD_DIR)/test_snappy
	"$(RUN_DIR)/test_snappy"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
