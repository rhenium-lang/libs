# Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>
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

OBJS    := $(BUILD_DIR)/wav.o $(BUILD_DIR)/flac_meta.o
CERTS   := $(BUILD_DIR)/wav.rhcert $(BUILD_DIR)/flac_meta.rhcert
IFACES  := $(IFACE_DIR)/audio.wav.rhi $(IFACE_DIR)/audio.flac_meta.rhi
HEADERS := $(BUILD_DIR)/wav.h $(BUILD_DIR)/flac_meta.h
LIB     := $(BUILD_DIR)/librhenium_audio.a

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

$(BUILD_DIR)/wav.o $(BUILD_DIR)/wav.h $(BUILD_DIR)/wav.rhcert $(IFACE_DIR)/audio.wav.rhi &: wav.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/audio.wav.rhi" \
		--emit-certificate="$(BUILD_DIR)/wav.rhcert" \
		--emit-header="$(BUILD_DIR)/wav.h" \
		--emit-obj="$(BUILD_DIR)/wav.o"

$(BUILD_DIR)/flac_meta.o $(BUILD_DIR)/flac_meta.h $(BUILD_DIR)/flac_meta.rhcert $(IFACE_DIR)/audio.flac_meta.rhi &: flac_meta.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/audio.flac_meta.rhi" \
		--emit-certificate="$(BUILD_DIR)/flac_meta.rhcert" \
		--emit-header="$(BUILD_DIR)/flac_meta.h" \
		--emit-obj="$(BUILD_DIR)/flac_meta.o"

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
	@echo "PASS: all 2 audio object files have zero undefined external symbols (nm -u empty)"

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
	@echo "PASS: all 2 audio object files have zero trap instructions (ud2/int3/brk/udf)"

check-stack: $(IFACES)
	@for m in wav flac_meta; do \
		"$(RHENIUMC)" "$${m}.rhn" --check --minimal-tcb --max-stack-bytes=4096 $(_CACHE_FLAG) -I "$(IFACE_DIR)" || exit 1; \
	done
	@echo "PASS: all 2 audio modules fit within <= 4096 B call-graph stack budget"

check-cxx-headers: $(HEADERS)
	@printf '#include "wav.h"\n#include "flac_meta.h"\nint main() { return 0; }\n' | \
		"$(CXX)" -std=c++20 -x c++ -fsyntax-only -Wall -Wextra -Werror -I"$(BUILD_DIR)" - || exit 1
	@echo "PASS: generated C headers compile cleanly under C++20 (-Wall -Wextra -Werror)"

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_audio: test/test_audio.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" -lm -o "$@"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_audio_clients.rhn --check --minimal-tcb $(_CACHE_FLAG) -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium audio client contracts compose cleanly under --minimal-tcb"

test: lib check-symbols check-traps check-stack check-cxx-headers test-rhenium-clients $(BUILD_DIR)/test_audio
	"$(RUN_DIR)/test_audio"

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
