# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check test test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar
NM                  ?= nm

BUILD_DIR ?= build
IFACE_DIR ?= ifaces

RHN_FLAGS ?= -O2 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra -Werror

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)

OBJS    := $(BUILD_DIR)/semver_v2.o
CERTS   := $(BUILD_DIR)/semver_v2.rhcert
IFACES  := $(IFACE_DIR)/semver.v2.rhi
HEADERS := $(BUILD_DIR)/semver_v2.h
LIB     := $(BUILD_DIR)/librhenium_semver.a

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

$(BUILD_DIR)/semver_v2.o $(BUILD_DIR)/semver_v2.h $(BUILD_DIR)/semver_v2.rhcert $(IFACE_DIR)/semver.v2.rhi &: semver_v2.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/semver.v2.rhi" \
		--emit-certificate="$(BUILD_DIR)/semver_v2.rhcert" \
		--emit-header="$(BUILD_DIR)/semver_v2.h" \
		--emit-obj="$(BUILD_DIR)/semver_v2.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS) $(OBJS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done
	@syms=$$("$(NM)" -u "$(BUILD_DIR)/semver_v2.o") || exit 1; \
	if [ -n "$$syms" ]; then \
		echo "FAIL: unexpected undefined external symbols in semver_v2.o:" >&2; \
		printf '%s\n' "$$syms" >&2; \
		exit 1; \
	fi

lib: $(LIB) $(IFACES) $(HEADERS) verify

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_semver_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium semver.v2 client contracts compose cleanly under --minimal-tcb"

$(BUILD_DIR)/test_semver: test/test_semver.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	$(CC) $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test: lib test-rhenium-clients $(BUILD_DIR)/test_semver
	"$(RUN_DIR)/test_semver"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
