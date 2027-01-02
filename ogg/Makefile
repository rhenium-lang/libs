# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check-symbols check-traps check-stack check-cxx-headers check test test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar
NM                  ?= nm
OBJDUMP             ?= objdump
CXX                 ?= c++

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

OBJS    := $(BUILD_DIR)/ogg_stream.o
CERTS   := $(BUILD_DIR)/ogg_stream.rhcert
IFACES  := $(IFACE_DIR)/ogg.stream.rhi
HEADERS := $(BUILD_DIR)/ogg_stream.h
LIB     := $(BUILD_DIR)/librhenium_ogg.a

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

$(BUILD_DIR)/ogg_stream.o $(BUILD_DIR)/ogg_stream.h $(BUILD_DIR)/ogg_stream.rhcert $(IFACE_DIR)/ogg.stream.rhi &: ogg_stream.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/ogg.stream.rhi" \
		--emit-certificate="$(BUILD_DIR)/ogg_stream.rhcert" \
		--emit-header="$(BUILD_DIR)/ogg_stream.h" \
		--emit-obj="$(BUILD_DIR)/ogg_stream.o"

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
	@echo "PASS: ogg_stream.o has zero undefined external symbols (nm -u empty)"

check-traps: $(OBJS)
	@for o in $(OBJS); do \
		disasm="$$("$(OBJDUMP)" -d "$$o")" || exit 1; \
		traps="$$(printf '%s\n' "$$disasm" | grep -E '\b(ud2|int3|brk|udf)\b' || true)"; \
		if [ -n "$$traps" ]; then \
			echo "FAIL: unexpected trap instructions in $$o:"; \
			printf '%s\n' "$$traps"; \
			exit 1; \
		fi; \
	done
	@echo "PASS: ogg_stream.o has zero trap instructions (ud2/int3/brk/udf)"

check-stack: $(IFACES)
	"$(RHENIUMC)" ogg_stream.rhn --check --minimal-tcb --max-stack-bytes=4096 $(_CACHE_FLAG) -I "$(IFACE_DIR)"
	@echo "PASS: ogg.stream fits within <= 4096 B call-graph stack budget"

check-cxx-headers: $(HEADERS)
	@printf '#include "ogg_stream.h"\nint main() { return 0; }\n' | \
		"$(CXX)" -std=c++20 -x c++ -fsyntax-only -Wall -Wextra -Werror -I"$(BUILD_DIR)" - || exit 1
	@echo "PASS: generated C header ogg_stream.h compiles cleanly under C++20 (-Wall -Wextra -Werror)"

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_ogg: test/test_ogg.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -o "$@"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_ogg_client.rhn --check --minimal-tcb $(_CACHE_FLAG) -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium Ogg client contracts compose cleanly under --minimal-tcb"

test: lib check-symbols check-traps check-stack check-cxx-headers test-rhenium-clients $(BUILD_DIR)/test_ogg
	"$(RUN_DIR)/test_ogg"

check: test

clean:
	@for d in "$(BUILD_DIR)" "$(IFACE_DIR)"; do \
		case "$$d" in \
			""|"/"|"."|".."|"$$HOME"|"/usr"|"/etc"|"/var"|"/tmp") echo "FAIL: refusing to clean unsafe path '$$d'" >&2; exit 1 ;; \
		esac; \
	done
	@if [ -d "$(BUILD_DIR)" ] && [ ! -f "$(CONFIG_STAMP)" ]; then \
		echo "FAIL: refusing to clean $(BUILD_DIR) without build marker $(CONFIG_STAMP)" >&2; \
		exit 1; \
	fi
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
