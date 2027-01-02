# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check-symbols check test test-rhenium-clients clean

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

OBJS    := $(BUILD_DIR)/qoi.o
CERTS   := $(BUILD_DIR)/qoi.rhcert
IFACES  := $(IFACE_DIR)/qoi.codec.rhi
HEADERS := $(BUILD_DIR)/qoi.h
LIB     := $(BUILD_DIR)/librhenium_qoi.a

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

$(BUILD_DIR)/qoi.o $(BUILD_DIR)/qoi.h $(BUILD_DIR)/qoi.rhcert $(IFACE_DIR)/qoi.codec.rhi &: qoi.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/qoi.codec.rhi" \
		--emit-certificate="$(BUILD_DIR)/qoi.rhcert" \
		--emit-header="$(BUILD_DIR)/qoi.h" \
		--emit-obj="$(BUILD_DIR)/qoi.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

check-symbols: $(OBJS)
	@undef="$$("$(NM)" -u "$(BUILD_DIR)/qoi.o")" || exit 1; \
	if [ -n "$$undef" ]; then \
		echo "FAIL: unexpected undefined external symbols in $(BUILD_DIR)/qoi.o:"; \
		printf '%s\n' "$$undef"; \
		exit 1; \
	fi
	@echo "PASS: qoi.o has zero undefined external symbols (nm -u empty)"

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_qoi: test/test_qoi.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_qoi_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium qoi.codec client contracts compose cleanly under --minimal-tcb"

test: lib check-symbols test-rhenium-clients $(BUILD_DIR)/test_qoi
	"$(RUN_DIR)/test_qoi"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
