# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check test clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar

BUILD_DIR    ?= build
IFACE_DIR    ?= ifaces
DECIMAL_DIR  ?= ../decimal

RHN_FLAGS ?= -O3 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)

OBJS    := $(BUILD_DIR)/json_pull.o
CERTS   := $(BUILD_DIR)/json_pull.rhcert
IFACES  := $(IFACE_DIR)/json.pull.rhi
HEADERS := $(BUILD_DIR)/json_pull.h
LIB     := $(BUILD_DIR)/librhenium_json_pull.a

DECIMAL_IFACE := $(DECIMAL_DIR)/ifaces/decimal.f64.rhi
DECIMAL_LIB   := $(DECIMAL_DIR)/build/librhenium_decimal.a

all: lib

ifeq ($(filter clean,$(MAKECMDGOALS)),)
_CONFIG_SYNC := $(shell mkdir -p "$(BUILD_DIR)" && (printf '%s\n' '$(CONFIG_SIG)' | cmp -s - "$(CONFIG_STAMP)" 2>/dev/null || printf '%s\n' '$(CONFIG_SIG)' > "$(CONFIG_STAMP)"))
endif

$(CONFIG_STAMP):
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	@printf '%s\n' '$(CONFIG_SIG)' > "$@"

$(DECIMAL_IFACE) $(DECIMAL_LIB):
	$(MAKE) -C "$(DECIMAL_DIR)" lib RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" CC="$(CC)" AR="$(AR)" RHN_FLAGS="$(RHN_FLAGS)"

$(BUILD_DIR)/json_pull.stamp: json_pull.rhn $(DECIMAL_IFACE) $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" -I "$(DECIMAL_DIR)/ifaces" \
		--emit-interface="$(IFACE_DIR)/json.pull.rhi" \
		--emit-certificate="$(BUILD_DIR)/json_pull.rhcert" \
		--emit-header="$(BUILD_DIR)/json_pull.h" \
		--emit-obj="$(BUILD_DIR)/json_pull.o"
	@touch "$@"

$(BUILD_DIR)/json_pull.o $(BUILD_DIR)/json_pull.h $(BUILD_DIR)/json_pull.rhcert $(IFACE_DIR)/json.pull.rhi: $(BUILD_DIR)/json_pull.stamp
	@if [ ! -f "$@" ]; then rm -f "$<" && $(MAKE) "$<"; fi

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_json_pull: test/test_json_pull.c $(LIB) $(DECIMAL_LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" "$(DECIMAL_LIB)" -lm -o "$@"

test: lib $(BUILD_DIR)/test_json_pull
	"$(RUN_DIR)/test_json_pull"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
