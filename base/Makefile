# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check test test-negative test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar

BUILD_DIR       ?= build
IFACE_DIR       ?= ifaces
PROOF_CACHE_DIR ?=

RHN_FLAGS ?= -O2 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra -Werror

ifneq ($(strip $(PROOF_CACHE_DIR)),)
  _CACHE_FLAG := --proof-cache-dir="$(PROOF_CACHE_DIR)"
else
  _CACHE_FLAG :=
endif

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)

OBJS    := $(BUILD_DIR)/base64.o $(BUILD_DIR)/hex.o $(BUILD_DIR)/percent.o
CERTS   := $(BUILD_DIR)/base64.rhcert $(BUILD_DIR)/hex.rhcert $(BUILD_DIR)/percent.rhcert
IFACES  := $(IFACE_DIR)/base.base64.rhi $(IFACE_DIR)/base.hex.rhi $(IFACE_DIR)/base.percent.rhi
HEADERS := $(BUILD_DIR)/base64.h $(BUILD_DIR)/hex.h $(BUILD_DIR)/percent.h
LIB     := $(BUILD_DIR)/librhenium_base.a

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

$(BUILD_DIR)/base64.o $(BUILD_DIR)/base64.h $(BUILD_DIR)/base64.rhcert $(IFACE_DIR)/base.base64.rhi &: base64.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/base.base64.rhi" \
		--emit-certificate="$(BUILD_DIR)/base64.rhcert" \
		--emit-header="$(BUILD_DIR)/base64.h" \
		--emit-obj="$(BUILD_DIR)/base64.o"

$(BUILD_DIR)/hex.o $(BUILD_DIR)/hex.h $(BUILD_DIR)/hex.rhcert $(IFACE_DIR)/base.hex.rhi &: hex.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/base.hex.rhi" \
		--emit-certificate="$(BUILD_DIR)/hex.rhcert" \
		--emit-header="$(BUILD_DIR)/hex.h" \
		--emit-obj="$(BUILD_DIR)/hex.o"

$(BUILD_DIR)/percent.o $(BUILD_DIR)/percent.h $(BUILD_DIR)/percent.rhcert $(IFACE_DIR)/base.percent.rhi &: percent.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/base.percent.rhi" \
		--emit-certificate="$(BUILD_DIR)/percent.rhcert" \
		--emit-header="$(BUILD_DIR)/percent.h" \
		--emit-obj="$(BUILD_DIR)/percent.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_base: test/test_base.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test-negative:
	@set -e; \
	"$(RHENIUMC)" test/pos_secret_ct.rhn --check; \
	check_neg() { \
		file="$$1"; expected="$$2"; \
		if out="$$("$(RHENIUMC)" "$$file" --check 2>&1)"; then \
			echo "FAIL: negative secret CT test $$file unexpectedly compiled!"; \
			exit 1; \
		fi; \
		case "$$out" in \
			*"$$expected"*) ;; \
			*) \
				echo "FAIL: $$file failed with unexpected diagnostic (expected '$$expected'):"; \
				printf '%s\n' "$$out"; \
				exit 1; \
				;; \
		esac; \
	}; \
	check_neg test/neg_secret_branch.rhn "error[type]: cannot branch on \`secret\` condition"; \
	check_neg test/neg_secret_div.rhn    "error[type]: division and remainder are forbidden on \`secret\` values"; \
	check_neg test/neg_secret_index.rhn  "error[type]: cannot index memory or vector lane with \`secret\` index"; \
	check_neg test/neg_secret_leak.rhn   "error[type]: cannot implicitly convert \`secret\` value to public type"; \
	check_neg test/neg_secret_shift.rhn  "error[type]: shift count cannot be \`secret\`"; \
	count=0; \
	for f in test/neg_*.rhn; do \
		count=$$((count + 1)); \
	done; \
	if [ "$$count" -ne 5 ]; then \
		echo "FAIL: found $$count test/neg_*.rhn fixtures but Makefile checks 5; update test-negative!"; \
		exit 1; \
	fi; \
	echo "PASS: positive CT control passed and all $$count negative secret constant-time diagnostics verified"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_base_clients.rhn --check --minimal-tcb $(_CACHE_FLAG) -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium base codec client contracts compose cleanly under --minimal-tcb"

test: lib test-negative test-rhenium-clients $(BUILD_DIR)/test_base
	"$(RUN_DIR)/test_base"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
