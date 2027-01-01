# Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>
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

OBJS    := $(BUILD_DIR)/qoi.o $(BUILD_DIR)/gif.o $(BUILD_DIR)/bmp.o
CERTS   := $(BUILD_DIR)/qoi.rhcert $(BUILD_DIR)/gif.rhcert $(BUILD_DIR)/bmp.rhcert
IFACES  := $(IFACE_DIR)/image.qoi.rhi $(IFACE_DIR)/image.gif.rhi $(IFACE_DIR)/image.bmp.rhi
HEADERS := $(BUILD_DIR)/qoi.h $(BUILD_DIR)/gif.h $(BUILD_DIR)/bmp.h
LIB     := $(BUILD_DIR)/librhenium_image.a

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

$(BUILD_DIR)/qoi.o $(BUILD_DIR)/qoi.h $(BUILD_DIR)/qoi.rhcert $(IFACE_DIR)/image.qoi.rhi &: qoi.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/image.qoi.rhi" \
		--emit-certificate="$(BUILD_DIR)/qoi.rhcert" \
		--emit-header="$(BUILD_DIR)/qoi.h" \
		--emit-obj="$(BUILD_DIR)/qoi.o"

$(BUILD_DIR)/gif.o $(BUILD_DIR)/gif.h $(BUILD_DIR)/gif.rhcert $(IFACE_DIR)/image.gif.rhi &: gif.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/image.gif.rhi" \
		--emit-certificate="$(BUILD_DIR)/gif.rhcert" \
		--emit-header="$(BUILD_DIR)/gif.h" \
		--emit-obj="$(BUILD_DIR)/gif.o"

$(BUILD_DIR)/bmp.o $(BUILD_DIR)/bmp.h $(BUILD_DIR)/bmp.rhcert $(IFACE_DIR)/image.bmp.rhi &: bmp.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/image.bmp.rhi" \
		--emit-certificate="$(BUILD_DIR)/bmp.rhcert" \
		--emit-header="$(BUILD_DIR)/bmp.h" \
		--emit-obj="$(BUILD_DIR)/bmp.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_image: test/test_image.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_image_clients.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium image client contracts compose cleanly under --minimal-tcb"

test: lib test-rhenium-clients $(BUILD_DIR)/test_image
	"$(RUN_DIR)/test_image"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
