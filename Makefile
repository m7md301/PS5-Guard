# Makefile - PS5 Guard v1.3.0 (PS5 payload + host build)
#
# Console payload (needs ps5-payload-sdk + host LLVM 18):
#   export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
#   make                     -> ps5-guard.elf
#
# Host build + smoke test (plain cc + python3 + curl):
#   make host                -> build/guard-host
#   make test                -> tests/host-test.sh

PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk

# prospero-clang looks for llvm-config-* on PATH; point it explicitly.
ifndef LLVM_CONFIG
LLVM_CONFIG := $(shell command -v llvm-config-18 2>/dev/null || command -v llvm-config 2>/dev/null)
endif
ifneq ($(LLVM_CONFIG),)
export LLVM_CONFIG
endif

include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

ELF     := ps5-guard.elf
SRC     := src/main.c src/guard.c src/http.c src/json.c src/sha256.c \
           src/elfscan.c src/ember.c
HDR     := src/guard.h src/http.h src/json.h src/sha256.h src/elfscan.h src/ember.h
ASSET   := build/assets.c
RULES_GOOD := rules/known_good.txt
RULES_BAD  := rules/known_bad.txt
SEED    := build/rules_seed.c
CFLAGS  := -O2 -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare
CFLAGS  += -I src

all: $(ELF)

# Embed the single-page UI as a byte array (xxd ships with vim-common, or the
# standalone xxd package). Regenerated whenever the HTML changes.
$(ASSET): web/index.html
	@mkdir -p build
	xxd -i -n GUARD_UI_HTML $< > $@

# Embed the first-run trust-list seeds (rules/*.txt) as byte arrays. Existing
# data-dir rules are never overwritten by the payload.
RULES_BAD_NAMES := rules/known_bad_names.txt

$(SEED): $(RULES_GOOD) $(RULES_BAD) $(RULES_BAD_NAMES)
	@mkdir -p build
	xxd -i -n GUARD_RULES_KNOWN_GOOD $(RULES_GOOD) > $@
	xxd -i -n GUARD_RULES_KNOWN_BAD  $(RULES_BAD) >> $@
	xxd -i -n GUARD_RULES_KNOWN_BAD_NAMES $(RULES_BAD_NAMES) >> $@

$(ELF): $(SRC) $(HDR) $(ASSET) $(SEED)
	$(CC) $(CFLAGS) -o $@ $(SRC) $(ASSET) $(SEED)

# Normal Linux binary with the host compiler: same sources, -DHOST_BUILD
# changes only the default data directory ("/data/ps5guard" -> "./guard-data").
HOST_BIN := build/guard-host
host: $(HOST_BIN)

$(HOST_BIN): $(SRC) $(HDR) $(ASSET) $(SEED)
	@mkdir -p build
	cc -O1 -g -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare \
	   -DHOST_BUILD -I src -o $@ $(SRC) $(ASSET) $(SEED) -lpthread

test: $(HOST_BIN)
	sh tests/host-test.sh

clean:
	rm -rf build $(ELF)

.PHONY: all host test clean
