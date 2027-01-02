# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check test test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar

BUILD_DIR ?= build
IFACE_DIR ?= ifaces

RHN_FLAGS ?= -O3 --mcpu=generic --no-abort-alloc --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra -Werror

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)

OBJS    := $(BUILD_DIR)/json_string.o $(BUILD_DIR)/json_number.o $(BUILD_DIR)/json_codec.o
CERTS   := $(BUILD_DIR)/json_string.rhcert $(BUILD_DIR)/json_number.rhcert $(BUILD_DIR)/json_codec.rhcert
IFACES  := $(IFACE_DIR)/json.string.rhi $(IFACE_DIR)/json.number.rhi $(IFACE_DIR)/json.codec.rhi
HEADERS := $(BUILD_DIR)/rhenium_json.h
LIB     := $(BUILD_DIR)/librhenium_json.a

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

$(BUILD_DIR)/json_string.stamp: string.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/json.string.rhi" \
		--emit-certificate="$(BUILD_DIR)/json_string.rhcert" \
		--emit-obj="$(BUILD_DIR)/json_string.o"
	@touch "$@"

$(BUILD_DIR)/json_string.o $(BUILD_DIR)/json_string.rhcert $(IFACE_DIR)/json.string.rhi: $(BUILD_DIR)/json_string.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(BUILD_DIR)/json_number.stamp: number.rhn $(IFACE_DIR)/json.string.rhi $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/json.number.rhi" \
		--emit-certificate="$(BUILD_DIR)/json_number.rhcert" \
		--emit-obj="$(BUILD_DIR)/json_number.o"
	@touch "$@"

$(BUILD_DIR)/json_number.o $(BUILD_DIR)/json_number.rhcert $(IFACE_DIR)/json.number.rhi: $(BUILD_DIR)/json_number.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(BUILD_DIR)/json_codec.stamp: codec.rhn $(IFACE_DIR)/json.string.rhi $(IFACE_DIR)/json.number.rhi $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/json.codec.rhi" \
		--emit-certificate="$(BUILD_DIR)/json_codec.rhcert" \
		--emit-header="$(BUILD_DIR)/rhenium_json.h" \
		--emit-obj="$(BUILD_DIR)/json_codec.o"
	@touch "$@"

$(BUILD_DIR)/json_codec.o $(BUILD_DIR)/rhenium_json.h $(BUILD_DIR)/json_codec.rhcert $(IFACE_DIR)/json.codec.rhi: $(BUILD_DIR)/json_codec.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c..."; \
		"$(RHENIUM_VERIFY_CERT)" "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_json: test/test_json.c $(LIB) $(HEADERS) rhenium_json_constants.h $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" -I. "$<" "$(LIB)" -o "$@"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_json_clients.rhn --check --emit-certificate="$(BUILD_DIR)/pos_json_clients.rhcert" -I "$(IFACE_DIR)"
	"$(RHENIUM_VERIFY_CERT)" "$(BUILD_DIR)/pos_json_clients.rhcert"
	@echo "PASS: native Rhenium json client contracts verified"

test: lib test-rhenium-clients $(BUILD_DIR)/test_json
	"$(RUN_DIR)/test_json"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
