# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check test test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar

BUILD_DIR   ?= build
IFACE_DIR   ?= ifaces
DECIMAL_DIR ?= ../decimal

RHN_FLAGS ?= -O2 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra -Werror

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)|AR=$(AR)|DECIMAL_DIR=$(DECIMAL_DIR)

OBJS    := $(BUILD_DIR)/toml_pull.o
CERTS   := $(BUILD_DIR)/toml_pull.rhcert
IFACES  := $(IFACE_DIR)/toml.pull.rhi
HEADERS := $(BUILD_DIR)/toml_pull.h
LIB     := $(BUILD_DIR)/librhenium_toml.a

DECIMAL_IFACE := $(DECIMAL_DIR)/ifaces/decimal.f64.rhi
DECIMAL_LIB   := $(DECIMAL_DIR)/build/librhenium_decimal.a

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

$(DECIMAL_IFACE) $(DECIMAL_LIB) &: $(DECIMAL_DIR)/decimal_f64.rhn
	$(MAKE) -C "$(DECIMAL_DIR)" lib RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)"

$(BUILD_DIR)/toml_pull.o $(BUILD_DIR)/toml_pull.h $(BUILD_DIR)/toml_pull.rhcert $(IFACE_DIR)/toml.pull.rhi &: toml_pull.rhn $(DECIMAL_IFACE) $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" -I "$(DECIMAL_DIR)/ifaces" \
		--emit-interface="$(IFACE_DIR)/toml.pull.rhi" \
		--emit-certificate="$(BUILD_DIR)/toml_pull.rhcert" \
		--emit-header="$(BUILD_DIR)/toml_pull.h" \
		--emit-obj="$(BUILD_DIR)/toml_pull.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/pos_toml_client: test/pos_toml_client.rhn $(LIB) $(DECIMAL_LIB) $(IFACES) $(CONFIG_STAMP)
	"$(RHENIUMC)" "$<" -O2 --mcpu=generic --no-abort-alloc --minimal-tcb \
		-I "$(IFACE_DIR)" -I "$(DECIMAL_DIR)/ifaces" "$(LIB)" "$(DECIMAL_LIB)" -o "$@"

test-rhenium-clients: verify $(BUILD_DIR)/pos_toml_client
	"$(RUN_DIR)/pos_toml_client"
	@echo "PASS: native Rhenium toml.pull client proved under --minimal-tcb and executed cleanly"

$(BUILD_DIR)/test_toml: test/test_toml.c $(LIB) $(DECIMAL_LIB) $(HEADERS) $(CONFIG_STAMP)
	$(CC) $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" "$(DECIMAL_LIB)" -lm -o "$@"

test: lib test-rhenium-clients $(BUILD_DIR)/test_toml
	"$(RUN_DIR)/test_toml"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
