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

OBJS         := $(BUILD_DIR)/elf_parser.o
CERTS        := $(BUILD_DIR)/elf_parser.rhcert
IFACES       := $(IFACE_DIR)/elf.parser.rhi
HEADERS      := $(BUILD_DIR)/elf_parser.h
VERIFY_STAMP := $(BUILD_DIR)/elf_parser.verified
LIB          := $(BUILD_DIR)/librhenium_elf.a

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

$(BUILD_DIR)/elf_parser.o $(BUILD_DIR)/elf_parser.h $(BUILD_DIR)/elf_parser.rhcert $(IFACE_DIR)/elf.parser.rhi &: elf_parser.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/elf.parser.rhi" \
		--emit-certificate="$(BUILD_DIR)/elf_parser.rhcert" \
		--emit-header="$(BUILD_DIR)/elf_parser.h" \
		--emit-obj="$(BUILD_DIR)/elf_parser.o"

$(VERIFY_STAMP): $(CERTS) $(OBJS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done
	@if command -v nm >/dev/null 2>&1; then \
		undef="$$(nm -u "$(BUILD_DIR)/elf_parser.o")"; \
		if [ -n "$$undef" ]; then \
			echo "FAIL: unexpected undefined symbols in elf_parser.o:"; \
			printf '%s\n' "$$undef"; \
			exit 1; \
		fi; \
	fi
	@touch "$@"

verify: $(VERIFY_STAMP)

$(LIB): $(OBJS) $(VERIFY_STAMP)
	$(AR) rcs "$@" $(OBJS)

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_elf: test/test_elf.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	$(CC) $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_elf_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium ELF client contracts compose cleanly under --minimal-tcb"

test: lib test-rhenium-clients $(BUILD_DIR)/test_elf
	"$(RUN_DIR)/test_elf" "$(BUILD_DIR)/test_elf" "$(BUILD_DIR)/elf_parser.o" "$$(command -v "$(RHENIUMC)" 2>/dev/null || true)"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
