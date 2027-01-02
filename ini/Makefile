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
SQ := '
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)|AR=$(AR)|NM=$(NM)
CONFIG_SIG_Q := '$(subst $(SQ),'\'',$(CONFIG_SIG))'

OBJS    := $(BUILD_DIR)/ini_parser.o
CERTS   := $(BUILD_DIR)/ini_parser.rhcert
IFACES  := $(IFACE_DIR)/ini.parser.rhi
HEADERS := $(BUILD_DIR)/ini_parser.h
LIB     := $(BUILD_DIR)/librhenium_ini.a

all: lib

ifeq ($(filter clean,$(MAKECMDGOALS)),)
_CONFIG_SYNC := $(shell mkdir -p "$(BUILD_DIR)" && (printf '%s\n' $(CONFIG_SIG_Q) | cmp -s - "$(CONFIG_STAMP)" 2>/dev/null || printf '%s\n' $(CONFIG_SIG_Q) > "$(CONFIG_STAMP)"))
ifneq ($(.SHELLSTATUS),0)
$(error Failed to synchronize build configuration stamp $(CONFIG_STAMP))
endif
endif

$(CONFIG_STAMP):
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	@printf '%s\n' $(CONFIG_SIG_Q) > "$@"

$(BUILD_DIR)/ini_parser.o $(BUILD_DIR)/ini_parser.h $(BUILD_DIR)/ini_parser.rhcert $(IFACE_DIR)/ini.parser.rhi &: ini_parser.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/ini.parser.rhi" \
		--emit-certificate="$(BUILD_DIR)/ini_parser.rhcert" \
		--emit-header="$(BUILD_DIR)/ini_parser.h" \
		--emit-obj="$(BUILD_DIR)/ini_parser.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS) $(OBJS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done
	@undef=$$("$(NM)" -u "$(BUILD_DIR)/ini_parser.o") || exit 1; \
	if [ -n "$$undef" ]; then \
		echo "ERROR: unexpected undefined external symbols in $(BUILD_DIR)/ini_parser.o:"; \
		echo "$$undef"; \
		exit 1; \
	fi

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/pos_ini_client: test/pos_ini_client.rhn $(LIB) $(IFACES) $(CONFIG_STAMP)
	"$(RHENIUMC)" "$<" -O2 --mcpu=generic --no-abort-alloc --minimal-tcb \
		-I "$(IFACE_DIR)" "$(LIB)" -o "$@"

test-rhenium-clients: verify $(BUILD_DIR)/pos_ini_client
	"$(RUN_DIR)/pos_ini_client"
	@echo "PASS: native Rhenium ini.parser client proved under --minimal-tcb and executed cleanly"

$(BUILD_DIR)/test_ini: test/test_ini.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	$(CC) $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test: lib test-rhenium-clients $(BUILD_DIR)/test_ini
	"$(RUN_DIR)/test_ini"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
