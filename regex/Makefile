# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check test clean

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

OBJS    := $(BUILD_DIR)/regex_nfa.o
CERTS   := $(BUILD_DIR)/regex_nfa.rhcert
IFACES  := $(IFACE_DIR)/regex.nfa.rhi
HEADERS := $(BUILD_DIR)/regex_nfa.h
LIB     := $(BUILD_DIR)/librhenium_regex.a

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

$(BUILD_DIR)/regex_nfa.stamp: regex_nfa.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/regex.nfa.rhi" \
		--emit-certificate="$(BUILD_DIR)/regex_nfa.rhcert" \
		--emit-header="$(BUILD_DIR)/regex_nfa.h" \
		--emit-obj="$(BUILD_DIR)/regex_nfa.o"
	@touch "$@"

$(BUILD_DIR)/regex_nfa.o $(BUILD_DIR)/regex_nfa.h $(BUILD_DIR)/regex_nfa.rhcert $(IFACE_DIR)/regex.nfa.rhi: $(BUILD_DIR)/regex_nfa.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_regex: test/test_regex.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test: lib $(BUILD_DIR)/test_regex
	"$(RUN_DIR)/test_regex"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
