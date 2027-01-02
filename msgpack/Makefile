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

OBJS    := $(BUILD_DIR)/msgpack_codec.o
CERTS   := $(BUILD_DIR)/msgpack_codec.rhcert
IFACES  := $(IFACE_DIR)/msgpack.codec.rhi
HEADERS := $(BUILD_DIR)/msgpack_codec.h
LIB     := $(BUILD_DIR)/librhenium_msgpack.a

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

$(BUILD_DIR)/msgpack_codec.o $(BUILD_DIR)/msgpack_codec.h $(BUILD_DIR)/msgpack_codec.rhcert $(IFACE_DIR)/msgpack.codec.rhi &: msgpack_codec.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/msgpack.codec.rhi" \
		--emit-certificate="$(BUILD_DIR)/msgpack_codec.rhcert" \
		--emit-header="$(BUILD_DIR)/msgpack_codec.h" \
		--emit-obj="$(BUILD_DIR)/msgpack_codec.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/pos_msgpack_client: test/pos_msgpack_client.rhn $(LIB) $(IFACES) $(CONFIG_STAMP)
	"$(RHENIUMC)" "$<" -O2 --mcpu=generic --no-abort-alloc --minimal-tcb -I "$(IFACE_DIR)" "$(LIB)" -o "$@"

test-rhenium-clients: $(BUILD_DIR)/pos_msgpack_client
	"$(RUN_DIR)/pos_msgpack_client"
	@echo "PASS: native Rhenium msgpack.codec client proved under --minimal-tcb and executed cleanly"

$(BUILD_DIR)/test_msgpack: test/test_msgpack.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	$(CC) $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test: lib test-rhenium-clients $(BUILD_DIR)/test_msgpack
	"$(RUN_DIR)/test_msgpack"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
