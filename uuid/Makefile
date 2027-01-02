# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check test test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar

BUILD_DIR ?= build
IFACE_DIR ?= ifaces

RHN_FLAGS ?= -O2 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra -Werror

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)

OBJS    := $(BUILD_DIR)/uuid_rfc9562.o
CERTS   := $(BUILD_DIR)/uuid_rfc9562.rhcert
IFACES  := $(IFACE_DIR)/uuid.rfc9562.rhi
HEADERS := $(BUILD_DIR)/uuid_rfc9562.h
LIB     := $(BUILD_DIR)/librhenium_uuid.a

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

$(BUILD_DIR)/uuid_rfc9562.o $(BUILD_DIR)/uuid_rfc9562.h $(BUILD_DIR)/uuid_rfc9562.rhcert $(IFACE_DIR)/uuid.rfc9562.rhi &: uuid_rfc9562.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/uuid.rfc9562.rhi" \
		--emit-certificate="$(BUILD_DIR)/uuid_rfc9562.rhcert" \
		--emit-header="$(BUILD_DIR)/uuid_rfc9562.h" \
		--emit-obj="$(BUILD_DIR)/uuid_rfc9562.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS) $(OBJS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done
	@if [ -n "$$(nm -u $(BUILD_DIR)/uuid_rfc9562.o)" ]; then \
		echo "FAIL: unexpected undefined external symbols in uuid_rfc9562.o:" >&2; \
		nm -u $(BUILD_DIR)/uuid_rfc9562.o >&2; \
		exit 1; \
	fi

lib: $(LIB) $(IFACES) $(HEADERS) verify

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_uuid_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium uuid.rfc9562 client contracts compose cleanly under --minimal-tcb"

$(BUILD_DIR)/test_uuid: test/test_uuid.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	$(CC) $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test: lib test-rhenium-clients $(BUILD_DIR)/test_uuid
	"$(RUN_DIR)/test_uuid"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
