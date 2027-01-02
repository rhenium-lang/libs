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

RHENIUMC_VER := $(shell "$(RHENIUMC)" --version 2>/dev/null | head -n 1)
CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|VER=$(RHENIUMC_VER)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)

OBJS    := $(BUILD_DIR)/websocket_frame.o
CERTS   := $(BUILD_DIR)/websocket_frame.rhcert
IFACES  := $(IFACE_DIR)/websocket.frame.rhi
HEADERS := $(BUILD_DIR)/websocket_frame.h
LIB     := $(BUILD_DIR)/librhenium_websocket.a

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

$(BUILD_DIR)/websocket_frame.o $(BUILD_DIR)/websocket_frame.h $(BUILD_DIR)/websocket_frame.rhcert $(IFACE_DIR)/websocket.frame.rhi &: websocket_frame.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/websocket.frame.rhi" \
		--emit-certificate="$(BUILD_DIR)/websocket_frame.rhcert" \
		--emit-header="$(BUILD_DIR)/websocket_frame.h" \
		--emit-obj="$(BUILD_DIR)/websocket_frame.o"

$(LIB): $(OBJS)
	rm -f "$@"
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_websocket: test/test_websocket.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_ws_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium websocket.frame client contracts compose cleanly under --minimal-tcb"

test: lib test-rhenium-clients $(BUILD_DIR)/test_websocket
	"$(RUN_DIR)/test_websocket"

check: test

clean:
	@if [ -z "$(BUILD_DIR)" ] || [ "$(BUILD_DIR)" = "/" ] || [ "$(BUILD_DIR)" = "." ]; then \
		echo "Refusing unsafe BUILD_DIR=$(BUILD_DIR)" >&2; exit 1; \
	fi
	@if [ -z "$(IFACE_DIR)" ] || [ "$(IFACE_DIR)" = "/" ] || [ "$(IFACE_DIR)" = "." ]; then \
		echo "Refusing unsafe IFACE_DIR=$(IFACE_DIR)" >&2; exit 1; \
	fi
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
