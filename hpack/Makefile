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

OBJS    := $(BUILD_DIR)/hpack_codec.o
CERTS   := $(BUILD_DIR)/hpack_codec.rhcert
IFACES  := $(IFACE_DIR)/hpack.codec.rhi
HEADERS := $(BUILD_DIR)/hpack_codec.h
LIB     := $(BUILD_DIR)/librhenium_hpack.a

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

$(BUILD_DIR)/hpack_codec.o $(BUILD_DIR)/hpack_codec.h $(BUILD_DIR)/hpack_codec.rhcert $(IFACE_DIR)/hpack.codec.rhi &: hpack_codec.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/hpack.codec.rhi" \
		--emit-certificate="$(BUILD_DIR)/hpack_codec.rhcert" \
		--emit-header="$(BUILD_DIR)/hpack_codec.h" \
		--emit-obj="$(BUILD_DIR)/hpack_codec.o"

$(LIB): $(OBJS)
	rm -f "$@"
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_hpack: test/test_hpack.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	$(CC) $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_hpack_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium hpack.codec client contracts compose cleanly under --minimal-tcb"

test: lib test-rhenium-clients $(BUILD_DIR)/test_hpack
	"$(RUN_DIR)/test_hpack"

check: test

clean:
	@case "$(BUILD_DIR)" in ""|"/"|"."|".."|"test"|"test/"|"./test"|"./test/"|*..*|test/*|./test/*) \
		echo "Refusing unsafe BUILD_DIR=$(BUILD_DIR)" >&2; exit 1 ;; \
	esac
	@case "$(IFACE_DIR)" in ""|"/"|"."|".."|"test"|"test/"|"./test"|"./test/"|*..*|test/*|./test/*) \
		echo "Refusing unsafe IFACE_DIR=$(IFACE_DIR)" >&2; exit 1 ;; \
	esac
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
