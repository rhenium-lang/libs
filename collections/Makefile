# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check-symbols check-stack check-traps check test test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar
NM                  ?= nm
OBJDUMP             ?= objdump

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

RHENIUMC_ID  := $(shell "$(RHENIUMC)" --version 2>/dev/null | head -n1; cksum "$$(command -v "$(RHENIUMC)" 2>/dev/null || printf '%s' "$(RHENIUMC)")" 2>/dev/null)
CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHENIUMC_ID=$(RHENIUMC_ID)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)

OBJS := $(BUILD_DIR)/ring.o $(BUILD_DIR)/bitset.o $(BUILD_DIR)/bloom.o $(BUILD_DIR)/heap.o $(BUILD_DIR)/lru.o
CERTS := $(BUILD_DIR)/ring.rhcert $(BUILD_DIR)/bitset.rhcert $(BUILD_DIR)/bloom.rhcert $(BUILD_DIR)/heap.rhcert $(BUILD_DIR)/lru.rhcert
IFACES := $(IFACE_DIR)/collections.ring.rhi $(IFACE_DIR)/collections.bitset.rhi $(IFACE_DIR)/collections.bloom.rhi $(IFACE_DIR)/collections.heap.rhi $(IFACE_DIR)/collections.lru.rhi
HEADERS := $(BUILD_DIR)/ring.h $(BUILD_DIR)/bitset.h $(BUILD_DIR)/bloom.h $(BUILD_DIR)/heap.h $(BUILD_DIR)/lru.h
LIB := $(BUILD_DIR)/librhenium_collections.a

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

$(BUILD_DIR)/ring.o $(BUILD_DIR)/ring.h $(BUILD_DIR)/ring.rhcert $(IFACE_DIR)/collections.ring.rhi &: ring.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/collections.ring.rhi" \
		--emit-certificate="$(BUILD_DIR)/ring.rhcert" \
		--emit-header="$(BUILD_DIR)/ring.h" \
		--emit-obj="$(BUILD_DIR)/ring.o"

$(BUILD_DIR)/bitset.o $(BUILD_DIR)/bitset.h $(BUILD_DIR)/bitset.rhcert $(IFACE_DIR)/collections.bitset.rhi &: bitset.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/collections.bitset.rhi" \
		--emit-certificate="$(BUILD_DIR)/bitset.rhcert" \
		--emit-header="$(BUILD_DIR)/bitset.h" \
		--emit-obj="$(BUILD_DIR)/bitset.o"

$(BUILD_DIR)/bloom.o $(BUILD_DIR)/bloom.h $(BUILD_DIR)/bloom.rhcert $(IFACE_DIR)/collections.bloom.rhi &: bloom.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/collections.bloom.rhi" \
		--emit-certificate="$(BUILD_DIR)/bloom.rhcert" \
		--emit-header="$(BUILD_DIR)/bloom.h" \
		--emit-obj="$(BUILD_DIR)/bloom.o"

$(BUILD_DIR)/heap.o $(BUILD_DIR)/heap.h $(BUILD_DIR)/heap.rhcert $(IFACE_DIR)/collections.heap.rhi &: heap.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/collections.heap.rhi" \
		--emit-certificate="$(BUILD_DIR)/heap.rhcert" \
		--emit-header="$(BUILD_DIR)/heap.h" \
		--emit-obj="$(BUILD_DIR)/heap.o"

$(BUILD_DIR)/lru.o $(BUILD_DIR)/lru.h $(BUILD_DIR)/lru.rhcert $(IFACE_DIR)/collections.lru.rhi &: lru.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/collections.lru.rhi" \
		--emit-certificate="$(BUILD_DIR)/lru.rhcert" \
		--emit-header="$(BUILD_DIR)/lru.h" \
		--emit-obj="$(BUILD_DIR)/lru.o"

$(LIB): $(OBJS)
	rm -f "$@"
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

check-symbols: $(OBJS)
	@for o in $(OBJS); do \
		undef="$$("$(NM)" -u "$$o")" || exit 1; \
		if [ -n "$$undef" ]; then \
			echo "FAIL: unexpected undefined external symbols in $$o:"; \
			printf '%s\n' "$$undef"; \
			exit 1; \
		fi; \
	done
	@echo "PASS: all 5 collections object files have zero undefined external symbols (nm -u empty)"

check-traps: $(OBJS)
	@for o in $(OBJS); do \
		disasm="$$("$(OBJDUMP)" -d "$$o")" || exit 1; \
		traps="$$(printf '%s\n' "$$disasm" | grep -E '\b(ud2|int3)\b' || true)"; \
		if [ -n "$$traps" ]; then \
			echo "FAIL: unexpected trap instructions in $$o:"; \
			printf '%s\n' "$$traps"; \
			exit 1; \
		fi; \
	done
	@echo "PASS: all 5 collections object files have zero ud2/int3 trap instructions"

check-stack: $(IFACES)
	@for m in ring bitset bloom heap lru; do \
		"$(RHENIUMC)" "$${m}.rhn" --check --minimal-tcb --max-stack-bytes=4096 $(_CACHE_FLAG) -I "$(IFACE_DIR)" || exit 1; \
	done
	@echo "PASS: all 5 collections modules fit within <= 4096 B call-graph stack budget"

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_collections: test/test_collections.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -lm -o "$@"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_collections_clients.rhn --check --minimal-tcb $(_CACHE_FLAG) -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium collections client contracts compose cleanly under --minimal-tcb"

test: lib check-symbols check-traps check-stack test-rhenium-clients $(BUILD_DIR)/test_collections
	"$(RUN_DIR)/test_collections"

check: test

clean:
	@for d in "$(BUILD_DIR)" "$(IFACE_DIR)"; do \
		case "$$d" in \
			""|"/"|"."|"..") echo "FAIL: refusing to clean unsafe path '$$d'" >&2; exit 1 ;; \
		esac; \
	done
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
