# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check-symbols check-traps check-stack check-cxx-headers check test test-portable test-rhenium-clients clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar
NM                  ?= nm
OBJDUMP             ?= objdump
OBJCOPY             ?= objcopy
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

HAVE_SYSTEM_JPEGLIB ?= $(shell pkg-config --exists libjpeg 2>/dev/null && echo 1 || (printf '#include <stdio.h>\n#include <jpeglib.h>\nint main(void){return 0;}\n' | "$(CC)" -x c -fsyntax-only - >/dev/null 2>&1 && echo 1 || echo 0))
ifeq ($(HAVE_SYSTEM_JPEGLIB),1)
  JPEG_CFLAGS := -DHAVE_SYSTEM_JPEGLIB $(shell pkg-config --cflags libjpeg 2>/dev/null)
  JPEG_LIBS   := $(or $(strip $(shell pkg-config --libs libjpeg 2>/dev/null)),-ljpeg)
else
  JPEG_CFLAGS :=
  JPEG_LIBS   := -ldl
endif

RHENIUMC_ID  := $(shell "$(RHENIUMC)" --version 2>/dev/null | head -n1; cksum "$$(command -v "$(RHENIUMC)" 2>/dev/null || printf '%s' "$(RHENIUMC)")" 2>/dev/null)
CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHENIUMC_ID=$(RHENIUMC_ID)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)|HAVE_SYSTEM_JPEGLIB=$(HAVE_SYSTEM_JPEGLIB)

OBJS    := $(BUILD_DIR)/jpeg_codec.o
CERTS   := $(BUILD_DIR)/jpeg_codec.rhcert
IFACES  := $(IFACE_DIR)/jpeg.codec.rhi
HEADERS := $(BUILD_DIR)/jpeg_codec.h
LIB     := $(BUILD_DIR)/librhenium_jpeg.a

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

$(BUILD_DIR)/jpeg_codec.o $(BUILD_DIR)/jpeg_codec.h $(BUILD_DIR)/jpeg_codec.rhcert $(IFACE_DIR)/jpeg.codec.rhi &: jpeg_codec.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) $(_CACHE_FLAG) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/jpeg.codec.rhi" \
		--emit-certificate="$(BUILD_DIR)/jpeg_codec.rhcert" \
		--emit-header="$(BUILD_DIR)/jpeg_codec.h" \
		--emit-obj="$(BUILD_DIR)/jpeg_codec.o"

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
	@echo "PASS: jpeg_codec.o has zero undefined external symbols (nm -u empty)"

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
	@echo "PASS: jpeg_codec.o has zero trap instructions (ud2/int3/brk/udf)"

check-stack: $(IFACES)
	"$(RHENIUMC)" jpeg_codec.rhn --check --minimal-tcb --max-stack-bytes=32768 $(_CACHE_FLAG) -I "$(IFACE_DIR)"
	@echo "PASS: jpeg.codec fits within <= 32768 B static call-graph stack budget"

check-cxx-headers: $(HEADERS)
	@printf '#include "jpeg_codec.h"\nint main() { return 0; }\n' | \
		"$(CXX)" -std=c++20 -x c++ -fsyntax-only -Wall -Wextra -Werror -I"$(BUILD_DIR)" - || exit 1
	@echo "PASS: generated C header compiles cleanly under C++20 (-Wall -Wextra -Werror)"

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_jpeg: test/test_jpeg.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) $(JPEG_CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" $(JPEG_LIBS) -lm -o "$@"

$(BUILD_DIR)/jpeg_codec_noavx2.o: $(OBJS)
	@if "$(NM)" "$<" | grep -q __rhenium_cpu_mask; then \
		"$(OBJCOPY)" --globalize-symbol=__rhenium_cpu_mask "$<" "$@"; \
	else \
		cp "$<" "$@"; \
	fi

$(BUILD_DIR)/test_jpeg_portable: test/test_jpeg.c $(BUILD_DIR)/jpeg_codec_noavx2.o $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) $(JPEG_CFLAGS) -DTEST_NO_AVX2 -I"$(BUILD_DIR)" "$<" "$(BUILD_DIR)/jpeg_codec_noavx2.o" $(JPEG_LIBS) -lm -o "$@"

test-portable: $(BUILD_DIR)/test_jpeg_portable
	@if "$(NM)" "$(BUILD_DIR)/jpeg_codec.o" | grep -q __rhenium_cpu_mask; then \
		echo "Running full test suite with AVX2 dispatch disabled (portable 128-bit/scalar path)..."; \
		"$(RUN_DIR)/test_jpeg_portable"; \
	else \
		echo "PASS: target has no runtime AVX2 dispatch (portable 128-bit/scalar path covered by test_jpeg)"; \
	fi

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_jpeg_client.rhn --check --minimal-tcb $(_CACHE_FLAG) -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium jpeg.codec client contracts compose cleanly under --minimal-tcb"

test: lib check-symbols check-traps check-stack check-cxx-headers test-rhenium-clients $(BUILD_DIR)/test_jpeg test-portable
	"$(RUN_DIR)/test_jpeg"

check: test

clean:
	@for d in "$(BUILD_DIR)" "$(IFACE_DIR)"; do \
		case "$$d" in \
			""|"/"|"."|".."|"$$HOME"|"/usr"|"/etc"|"/var"|"/tmp") echo "FAIL: refusing to clean unsafe path '$$d'" >&2; exit 1 ;; \
		esac; \
	done
	@if [ -d "$(BUILD_DIR)" ] && [ ! -f "$(CONFIG_STAMP)" ]; then \
		echo "FAIL: refusing to clean $(BUILD_DIR) without build marker $(CONFIG_STAMP)" >&2; exit 1; \
	fi
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
