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

OBJS    := $(BUILD_DIR)/time_rfc3339.o
CERTS   := $(BUILD_DIR)/time_rfc3339.rhcert
IFACES  := $(IFACE_DIR)/time.rfc3339.rhi
HEADERS := $(BUILD_DIR)/time_rfc3339.h
LIB     := $(BUILD_DIR)/librhenium_time.a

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

$(BUILD_DIR)/time_rfc3339.o $(BUILD_DIR)/time_rfc3339.h $(BUILD_DIR)/time_rfc3339.rhcert $(IFACE_DIR)/time.rfc3339.rhi &: time_rfc3339.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/time.rfc3339.rhi" \
		--emit-certificate="$(BUILD_DIR)/time_rfc3339.rhcert" \
		--emit-header="$(BUILD_DIR)/time_rfc3339.h" \
		--emit-obj="$(BUILD_DIR)/time_rfc3339.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_time_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium time.rfc3339 client contracts compose cleanly under --minimal-tcb"

$(BUILD_DIR)/test_time: test/test_time.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test: lib test-rhenium-clients $(BUILD_DIR)/test_time
	"$(RUN_DIR)/test_time"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
