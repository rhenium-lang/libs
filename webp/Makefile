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
LDLIBS    ?= -ldl -lm

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)

OBJS    := $(BUILD_DIR)/webp_vp8l.o $(BUILD_DIR)/webp_vp8.o $(BUILD_DIR)/webp_codec.o
CERTS   := $(BUILD_DIR)/webp_vp8l.rhcert $(BUILD_DIR)/webp_vp8.rhcert $(BUILD_DIR)/webp_codec.rhcert
IFACES  := $(IFACE_DIR)/webp.vp8l.rhi $(IFACE_DIR)/webp.vp8.rhi $(IFACE_DIR)/webp.codec.rhi
HEADERS := $(BUILD_DIR)/webp_vp8l.h $(BUILD_DIR)/webp_vp8.h $(BUILD_DIR)/webp_codec.h
LIB     := $(BUILD_DIR)/librhenium_webp.a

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

$(BUILD_DIR)/webp_vp8l.o $(BUILD_DIR)/webp_vp8l.h $(BUILD_DIR)/webp_vp8l.rhcert $(IFACE_DIR)/webp.vp8l.rhi &: webp_vp8l.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/webp.vp8l.rhi" \
		--emit-certificate="$(BUILD_DIR)/webp_vp8l.rhcert" \
		--emit-header="$(BUILD_DIR)/webp_vp8l.h" \
		--emit-obj="$(BUILD_DIR)/webp_vp8l.o"

$(BUILD_DIR)/webp_vp8.o $(BUILD_DIR)/webp_vp8.h $(BUILD_DIR)/webp_vp8.rhcert $(IFACE_DIR)/webp.vp8.rhi &: webp_vp8.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/webp.vp8.rhi" \
		--emit-certificate="$(BUILD_DIR)/webp_vp8.rhcert" \
		--emit-header="$(BUILD_DIR)/webp_vp8.h" \
		--emit-obj="$(BUILD_DIR)/webp_vp8.o"

$(BUILD_DIR)/webp_codec.o $(BUILD_DIR)/webp_codec.h $(BUILD_DIR)/webp_codec.rhcert $(IFACE_DIR)/webp.codec.rhi &: webp_codec.rhn $(IFACE_DIR)/webp.vp8l.rhi $(IFACE_DIR)/webp.vp8.rhi $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/webp.codec.rhi" \
		--emit-certificate="$(BUILD_DIR)/webp_codec.rhcert" \
		--emit-header="$(BUILD_DIR)/webp_codec.h" \
		--emit-obj="$(BUILD_DIR)/webp_codec.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_webp: test/test_webp.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" $(LDLIBS) -o "$@"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_webp_clients.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium webp client contracts compose cleanly under --minimal-tcb"

test: lib test-rhenium-clients $(BUILD_DIR)/test_webp
	"$(RUN_DIR)/test_webp"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
