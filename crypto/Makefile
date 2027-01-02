# Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
.DELETE_ON_ERROR:
.PHONY: all lib verify check test test-portable test-negative test-rhenium-clients bench clean

RHENIUMC            ?= rheniumc
RHENIUM_VERIFY_CERT ?= rhenium-verify-cert
AR                  ?= ar

BUILD_DIR ?= build
IFACE_DIR ?= ifaces

RHN_FLAGS ?= -O3 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports
CFLAGS    ?= -O2 -Wall -Wextra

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

OBJS    := $(BUILD_DIR)/chacha20_poly1305.o $(BUILD_DIR)/sha256.o $(BUILD_DIR)/blake3.o \
           $(BUILD_DIR)/sha512.o $(BUILD_DIR)/aes_gcm.o $(BUILD_DIR)/x25519.o $(BUILD_DIR)/ed25519.o
CERTS   := $(BUILD_DIR)/chacha20_poly1305.rhcert $(BUILD_DIR)/sha256.rhcert $(BUILD_DIR)/blake3.rhcert \
           $(BUILD_DIR)/sha512.rhcert $(BUILD_DIR)/aes_gcm.rhcert $(BUILD_DIR)/x25519.rhcert $(BUILD_DIR)/ed25519.rhcert
IFACES  := $(IFACE_DIR)/crypto.chacha20_poly1305.rhi $(IFACE_DIR)/crypto.sha256.rhi $(IFACE_DIR)/crypto.blake3.rhi \
           $(IFACE_DIR)/crypto.sha512.rhi $(IFACE_DIR)/crypto.aes_gcm.rhi $(IFACE_DIR)/crypto.x25519.rhi $(IFACE_DIR)/crypto.ed25519.rhi
HEADERS := $(BUILD_DIR)/chacha20_poly1305.h $(BUILD_DIR)/sha256.h $(BUILD_DIR)/blake3.h \
           $(BUILD_DIR)/sha512.h $(BUILD_DIR)/aes_gcm.h $(BUILD_DIR)/x25519.h $(BUILD_DIR)/ed25519.h
LIB     := $(BUILD_DIR)/librhenium_crypto.a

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

$(BUILD_DIR)/chacha20_poly1305.o $(BUILD_DIR)/chacha20_poly1305.h $(BUILD_DIR)/chacha20_poly1305.rhcert $(IFACE_DIR)/crypto.chacha20_poly1305.rhi &: chacha20_poly1305.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/crypto.chacha20_poly1305.rhi" \
		--emit-certificate="$(BUILD_DIR)/chacha20_poly1305.rhcert" \
		--emit-header="$(BUILD_DIR)/chacha20_poly1305.h" \
		--emit-obj="$(BUILD_DIR)/chacha20_poly1305.o"

$(BUILD_DIR)/sha256.o $(BUILD_DIR)/sha256.h $(BUILD_DIR)/sha256.rhcert $(IFACE_DIR)/crypto.sha256.rhi &: sha256.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/crypto.sha256.rhi" \
		--emit-certificate="$(BUILD_DIR)/sha256.rhcert" \
		--emit-header="$(BUILD_DIR)/sha256.h" \
		--emit-obj="$(BUILD_DIR)/sha256.o"

$(BUILD_DIR)/blake3.o $(BUILD_DIR)/blake3.h $(BUILD_DIR)/blake3.rhcert $(IFACE_DIR)/crypto.blake3.rhi &: blake3.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/crypto.blake3.rhi" \
		--emit-certificate="$(BUILD_DIR)/blake3.rhcert" \
		--emit-header="$(BUILD_DIR)/blake3.h" \
		--emit-obj="$(BUILD_DIR)/blake3.o"

$(BUILD_DIR)/sha512.o $(BUILD_DIR)/sha512.h $(BUILD_DIR)/sha512.rhcert $(IFACE_DIR)/crypto.sha512.rhi &: sha512.rhn $(IFACE_DIR)/crypto.sha256.rhi $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/crypto.sha512.rhi" \
		--emit-certificate="$(BUILD_DIR)/sha512.rhcert" \
		--emit-header="$(BUILD_DIR)/sha512.h" \
		--emit-obj="$(BUILD_DIR)/sha512.o"

$(BUILD_DIR)/aes_gcm.o $(BUILD_DIR)/aes_gcm.h $(BUILD_DIR)/aes_gcm.rhcert $(IFACE_DIR)/crypto.aes_gcm.rhi &: aes_gcm.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/crypto.aes_gcm.rhi" \
		--emit-certificate="$(BUILD_DIR)/aes_gcm.rhcert" \
		--emit-header="$(BUILD_DIR)/aes_gcm.h" \
		--emit-obj="$(BUILD_DIR)/aes_gcm.o"

$(BUILD_DIR)/x25519.o $(BUILD_DIR)/x25519.h $(BUILD_DIR)/x25519.rhcert $(IFACE_DIR)/crypto.x25519.rhi &: x25519.rhn $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/crypto.x25519.rhi" \
		--emit-certificate="$(BUILD_DIR)/x25519.rhcert" \
		--emit-header="$(BUILD_DIR)/x25519.h" \
		--emit-obj="$(BUILD_DIR)/x25519.o"

$(BUILD_DIR)/ed25519.o $(BUILD_DIR)/ed25519.h $(BUILD_DIR)/ed25519.rhcert $(IFACE_DIR)/crypto.ed25519.rhi &: ed25519.rhn $(IFACE_DIR)/crypto.sha512.rhi $(IFACE_DIR)/crypto.x25519.rhi $(CONFIG_STAMP)
	@mkdir -p "$(BUILD_DIR)" "$(IFACE_DIR)"
	"$(RHENIUMC)" $< $(RHN_FLAGS) -I "$(IFACE_DIR)" \
		--emit-interface="$(IFACE_DIR)/crypto.ed25519.rhi" \
		--emit-certificate="$(BUILD_DIR)/ed25519.rhcert" \
		--emit-header="$(BUILD_DIR)/ed25519.h" \
		--emit-obj="$(BUILD_DIR)/ed25519.o"

$(LIB): $(OBJS)
	"$(AR)" rcs "$@" $(OBJS)

verify: $(CERTS)
	@for c in $(CERTS); do \
		echo "Verifying $$c (kernel-only)..."; \
		"$(RHENIUM_VERIFY_CERT)" --minimal-tcb "$$c" || exit 1; \
	done

lib: $(LIB) $(IFACES) $(HEADERS) verify

$(BUILD_DIR)/test_crypto: test/test_crypto.c test/blake3_official_vectors.h $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) $(OPENSSL_CFLAGS) -I"$(BUILD_DIR)" -Itest "$<" "$(LIB)" $(OPENSSL_LIBS) -o "$@"

$(BUILD_DIR)/test_crypto_modern: test/test_crypto_modern.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" $(CFLAGS) $(OPENSSL_CFLAGS) -I"$(BUILD_DIR)" -Itest "$<" "$(LIB)" $(OPENSSL_LIBS) -o "$@"

$(BUILD_DIR)/bench_crypto: bench/bench_crypto.c $(LIB) $(HEADERS) $(CONFIG_STAMP)
	"$(CC)" -O3 -Wall -Wextra $(OPENSSL_CFLAGS) -I"$(BUILD_DIR)" "$<" "$(LIB)" $(OPENSSL_LIBS) -o "$@"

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
	check_neg test/neg_secret_branch.rhn       "error[type]: cannot branch on \`secret\` condition"; \
	check_neg test/neg_secret_div.rhn          "error[type]: division and remainder are forbidden on \`secret\` values"; \
	check_neg test/neg_secret_div_exact.rhn    "error[type]: division and remainder are forbidden on \`secret\` values"; \
	check_neg test/neg_secret_index.rhn        "error[type]: cannot index memory or vector lane with \`secret\` index"; \
	check_neg test/neg_secret_leak.rhn         "error[type]: cannot implicitly convert \`secret\` value to public type"; \
	check_neg test/neg_secret_shift.rhn        "error[type]: shift count cannot be \`secret\`"; \
	check_neg test/neg_aes_sbox_index.rhn      "error[type]: cannot index memory or vector lane with \`secret\` index"; \
	check_neg test/neg_aes_ghash_leak.rhn      "error[type]: cannot implicitly convert \`secret\` value to public type"; \
	check_neg test/neg_x25519_scalar_branch.rhn "error[type]: cannot branch on \`secret\` condition"; \
	check_neg test/neg_ed25519_scalar_branch.rhn "error[type]: cannot branch on \`secret\` condition"; \
	check_neg test/neg_ed25519_table_index.rhn "error[type]: cannot index memory or vector lane with \`secret\` index"; \
	count=0; \
	for f in test/neg_*.rhn; do \
		count=$$((count + 1)); \
	done; \
	if [ "$$count" -ne 11 ]; then \
		echo "FAIL: found $$count test/neg_*.rhn fixtures but Makefile checks 11; update test-negative!"; \
		exit 1; \
	fi; \
	echo "PASS: positive CT control passed and all $$count negative secret constant-time diagnostics verified"

test-rhenium-clients: $(IFACES)
	"$(RHENIUMC)" test/pos_streaming_clients.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	"$(RHENIUMC)" test/pos_modern_clients.rhn --check --minimal-tcb -I "$(IFACE_DIR)"
	@echo "PASS: native Rhenium streaming & modern crypto client contracts compose cleanly under kernel-only verification"

test: lib test-negative test-rhenium-clients $(BUILD_DIR)/test_crypto $(BUILD_DIR)/test_crypto_modern
	"$(RUN_DIR)/test_crypto"
	"$(RUN_DIR)/test_crypto_modern"

test-portable:
	"$(MAKE)" test \
		BUILD_DIR="$(BUILD_DIR)_portable" \
		IFACE_DIR="$(IFACE_DIR)_portable" \
		RHN_FLAGS="$(RHN_FLAGS) -D FORCE_PORTABLE_CRYPTO"

check: test

bench: lib $(BUILD_DIR)/bench_crypto
	"$(RUN_DIR)/bench_crypto"

clean:
	rm -rf "$(BUILD_DIR)" "$(IFACE_DIR)" "$(BUILD_DIR)_portable" "$(IFACE_DIR)_portable"
