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

RUN_DIR := $(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))

HAVE_OPENSSL ?= $(shell pkg-config --exists libcrypto 2>/dev/null && echo 1 || echo 0)
ifeq ($(HAVE_OPENSSL),1)
  OPENSSL_CFLAGS := -DWITH_OPENSSL $(shell pkg-config --cflags libcrypto 2>/dev/null)
  OPENSSL_LIBS   := $(shell pkg-config --libs libcrypto 2>/dev/null)
else
  OPENSSL_CFLAGS :=
  OPENSSL_LIBS   :=
endif

CONFIG_STAMP := $(BUILD_DIR)/.build-config
CONFIG_SIG   := RHENIUMC=$(RHENIUMC)|RHN_FLAGS=$(RHN_FLAGS)|CC=$(CC)|CFLAGS=$(CFLAGS)|HAVE_OPENSSL=$(HAVE_OPENSSL)|OPENSSL_CFLAGS=$(OPENSSL_CFLAGS)|OPENSSL_LIBS=$(OPENSSL_LIBS)

OBJS    := $(BUILD_DIR)/asn1_der.o $(BUILD_DIR)/asn1_x509.o
CERTS   := $(BUILD_DIR)/asn1_der.rhcert $(BUILD_DIR)/asn1_x509.rhcert
IFACES  := $(IFACE_DIR)/asn1.der.rhi $(IFACE_DIR)/asn1.x509.rhi
HEADERS := $(BUILD_DIR)/asn1_der.h $(BUILD_DIR)/asn1_x509.h
LIB     := $(BUILD_DIR)/librhenium_asn1.a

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

$(BUILD_DIR)/asn1_der.o $(BUILD_DIR)/asn1_der.h $(BUILD_DIR)/asn1_der.rhcert $(IFACE_DIR)/asn1.der.rhi &: asn1_der.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/asn1.der.rhi" \
		--emit-certificate="$(BUILD_DIR)/asn1_der.rhcert" \
		--emit-header="$(BUILD_DIR)/asn1_der.h" \
		--emit-obj="$(BUILD_DIR)/asn1_der.o"

$(BUILD_DIR)/asn1_x509.o $(BUILD_DIR)/asn1_x509.h $(BUILD_DIR)/asn1_x509.rhcert $(IFACE_DIR)/asn1.x509.rhi &: asn1_x509.rhn $(IFACE_DIR)/asn1.der.rhi $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/asn1.x509.rhi" \
		--emit-certificate="$(BUILD_DIR)/asn1_x509.rhcert" \
		--emit-header="$(BUILD_DIR)/asn1_x509.h" \
		--emit-obj="$(BUILD_DIR)/asn1_x509.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (--minimal-tcb)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_rhenium_client.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium ASN.1/X.509 client contracts compose cleanly under --minimal-tcb"

$(BUILD_DIR)/test_asn1: test/test_asn1.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) $(OPENSSL_CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" $(OPENSSL_LIBS) -o "$@"

test: lib test-rhenium-clients $(BUILD_DIR)/test_asn1
	"$(RUN_DIR)/test_asn1"

check: test

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)"
