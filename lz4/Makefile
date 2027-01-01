# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check test clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar

BUILD_DIR ?= build
IFACE_DIR ?= ifaces

RHN_FLAGS ?= -O3 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)

OBJS    := $(BUILD_DIR)/lz4_block.o $(BUILD_DIR)/lz4_frame.o
CERTS   := $(BUILD_DIR)/lz4_block.rhcert $(BUILD_DIR)/lz4_frame.rhcert
IFACES  := $(IFACE_DIR)/lz4.block.rhi $(IFACE_DIR)/lz4.frame.rhi
HEADERS := $(BUILD_DIR)/lz4_block.h $(BUILD_DIR)/lz4_frame.h
LIB     := $(BUILD_DIR)/librhenium_lz4.a

all: lib

ifeq ($(filter clean,$(MAKECMDGOALS)),)
_CONFIG_SYNC := $(shell mkdir -p "$(BUILD_DIR)" && (printf '%s\n' '$(CONFIG_SIG)' | cmp -s - "$(CONFIG_STAMP)" 2>/dev/null || printf '%s\n' '$(CONFIG_SIG)' > "$(CONFIG_STAMP)"))
endif

$(CONFIG_STAMP):
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	@printf '%s\n' '$(CONFIG_SIG)' > "$@"

$(BUILD_DIR)/lz4_block.stamp: lz4_block.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/lz4.block.rhi" \
		--emit-certificate="$(BUILD_DIR)/lz4_block.rhcert" \
		--emit-header="$(BUILD_DIR)/lz4_block.h" \
		--emit-obj="$(BUILD_DIR)/lz4_block.o"
	@touch "$@"

$(BUILD_DIR)/lz4_block.o $(BUILD_DIR)/lz4_block.h $(BUILD_DIR)/lz4_block.rhcert $(IFACE_DIR)/lz4.block.rhi: $(BUILD_DIR)/lz4_block.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(BUILD_DIR)/lz4_frame.stamp: lz4_frame.rhn $(IFACE_DIR)/lz4.block.rhi $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/lz4.frame.rhi" \
		--emit-certificate="$(BUILD_DIR)/lz4_frame.rhcert" \
		--emit-header="$(BUILD_DIR)/lz4_frame.h" \
		--emit-obj="$(BUILD_DIR)/lz4_frame.o"
	@touch "$@"

$(BUILD_DIR)/lz4_frame.o $(BUILD_DIR)/lz4_frame.h $(BUILD_DIR)/lz4_frame.rhcert $(IFACE_DIR)/lz4.frame.rhi: $(BUILD_DIR)/lz4_frame.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

LIBLZ4_INC ?=
LIBLZ4_LIB ?=
ifneq ($(strip $(LIBLZ4_LIB)),)
  TEST_EXTRA_CFLAGS := -DWITH_LIBLZ4 -I"$(LIBLZ4_INC)"
  TEST_EXTRA_LIBS   := "$(LIBLZ4_LIB)"
else
  TEST_EXTRA_CFLAGS :=
  TEST_EXTRA_LIBS   :=
endif

$(BUILD_DIR)/test_lz4: test/test_lz4.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) $(TEST_EXTRA_CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" $(TEST_EXTRA_LIBS) -o "$@"

test: lib $(BUILD_DIR)/test_lz4
	"$(RUN_DIR)/test_lz4"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
