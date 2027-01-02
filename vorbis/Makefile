# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all ogg-deps lib verify check-symbols check-traps check-stack check-cxx-headers check test test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar
NM                  ?= nm
OBJDUMP             ?= objdump
CXX                 ?= c++

OGG_DIR       ?= ../ogg
OGG_BUILD_DIR ?= $(OGG_DIR)/build
OGG_IFACE_DIR ?= $(OGG_DIR)/ifaces
OGG_LIB       := $(OGG_BUILD_DIR)/librhenium_ogg.a
OGG_IFACES    := $(OGG_IFACE_DIR)/ogg.stream.rhi
OGG_HEADERS   := $(OGG_BUILD_DIR)/ogg_stream.h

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
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHENIUMC_ID=$(RHENIUMC_ID)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)|OGG_DIR=$(abspath $(OGG_DIR))

OBJS    := $(BUILD_DIR)/vorbis_decoder.o
CERTS   := $(BUILD_DIR)/vorbis_decoder.rhcert
IFACES  := $(IFACE_DIR)/vorbis.decoder.rhi
HEADERS := $(BUILD_DIR)/vorbis_decoder.h
LIB     := $(BUILD_DIR)/librhenium_vorbis.a

all: lib

ogg-deps:
	$(MAKE) -C "$(OGG_DIR)" lib \
		RHENIUMC="$(RHENIUMC)" RHENIUM_VERIFY_CERT="$(RHENIUM_VERIFY_CERT)" \
		CC="$(CC)" AR="$(AR)" PROOF_CACHE_DIR="$(PROOF_CACHE_DIR)" \
		BUILD_DIR="$(abspath $(OGG_BUILD_DIR))" IFACE_DIR="$(abspath $(OGG_IFACE_DIR))"

$(OGG_IFACES) $(OGG_HEADERS) $(OGG_LIB): | ogg-deps ; @:

ifeq ($(filter clean,$(MAKECMDGOALS)),)
_CONFIG_SYNC := $(shell mkdir -p "$(BUILD_DIR)" && (printf '%s\n' '$(CONFIG_SIG)' | cmp -s - "$(CONFIG_STAMP)" 2>/dev/null || printf '%s\n' '$(CONFIG_SIG)' > "$(CONFIG_STAMP)"))
ifneq ($(.SHELLSTATUS),0)
$(error Failed to synchronize build configuration stamp $(CONFIG_STAMP))
endif
endif

$(CONFIG_STAMP):
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	@printf '%s\n' '$(CONFIG_SIG)' > "$@"

$(BUILD_DIR)/vorbis_decoder.o $(BUILD_DIR)/vorbis_decoder.h $(BUILD_DIR)/vorbis_decoder.rhcert $(IFACE_DIR)/vorbis.decoder.rhi &: vorbis_decoder.rhn $(OGG_IFACES) $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" -I "$(OGG_IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/vorbis.decoder.rhi" \
		--emit-certificate="$(BUILD_DIR)/vorbis_decoder.rhcert" \
		--emit-header="$(BUILD_DIR)/vorbis_decoder.h" \
		--emit-obj="$(BUILD_DIR)/vorbis_decoder.o"

$(LIB): $(OBJS)
	rm -f "$@"
	"$(AR)" rcs "$@" $(OBJS)

verify: ogg-deps $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

check-symbols: ogg-deps $(OBJS)
	@nm_out="$$("$(NM)" -u "$(BUILD_DIR)/vorbis_decoder.o")" || exit 1; \
	undef="$$(printf '%s\n' "$$nm_out" | grep -Ev '^[[:space:]]*U[[:space:]]+__rhn_3ogg6stream__' | grep -v '^$$' || true)"; \
	if [ -n "$$undef" ]; then \
		echo "FAIL: unexpected undefined external symbols in vorbis_decoder.o:"; \
		printf '%s\n' "$$undef"; \
		exit 1; \
	fi
	@echo "PASS: vorbis_decoder.o has zero libc/libm/runtime undefined symbols (only verified ogg.stream)"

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
	@echo "PASS: vorbis_decoder.o has zero trap instructions (ud2/int3/brk/udf)"

check-stack: ogg-deps $(IFACES)
	"$(RHENIUMC)" vorbis_decoder.rhn --check --minimal-tcb --max-stack-bytes=4096 $(_CACHE_FLAG) -I "$(IFACE_DIR)" -I "$(OGG_IFACE_DIR)"
	@echo "PASS: vorbis.decoder fits within <= 4096 B call-graph stack budget"

check-cxx-headers: ogg-deps $(HEADERS)
	@printf '#include "ogg_stream.h"\n#include "vorbis_decoder.h"\nint main() { return 0; }\n' | \
		"$(CXX)" -std=c++20 -x c++ -fsyntax-only -Wall -Wextra -Werror -I"$(OGG_BUILD_DIR)" -I"$(BUILD_DIR)" - || exit 1
	@echo "PASS: generated C headers compile cleanly under C++20 (-Wall -Wextra -Werror)"

lib: ogg-deps $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_vorbis: test/test_vorbis.c $(LIB) $(OGG_LIB) $(HEADERS) $(OGG_HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) -I"$(BUILD_DIR)" -I"$(OGG_BUILD_DIR)" "$<" "$(LIB)" "$(OGG_LIB)" -lm -o "$@"

test-rhenium-clients: ogg-deps $(IFACES)
	"$(RHENIUMC)" test/pos_vorbis_client.rhn --check --minimal-tcb $(_CACHE_FLAG) -I "$(IFACE_DIR)" -I "$(OGG_IFACE_DIR)"
	@echo "PASS: native Rhenium Vorbis client contracts compose cleanly under --minimal-tcb"

test: lib check-symbols check-traps check-stack check-cxx-headers test-rhenium-clients $(BUILD_DIR)/test_vorbis
	"$(RUN_DIR)/test_vorbis"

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
