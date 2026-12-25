CC       ?= cc
WASM_CC  ?= $(shell [ -x /opt/homebrew/opt/llvm/bin/clang ] && echo /opt/homebrew/opt/llvm/bin/clang || echo clang)
CFLAGS   := -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off
WFLAGS   := --target=wasm32 -O3 -msimd128 -mbulk-memory -fno-builtin -nostdlib -ffp-contract=off -Wall -Wextra -Werror

.PHONY: all native wasm test clean

all: native wasm

native: bin/httpc_core

bin/httpc_core: src/httpc_core.c
	@mkdir -p bin
	$(CC) $(CFLAGS) -DHTTPC_NATIVE_MAIN src/httpc_core.c -o bin/httpc_core.tmp && mv -f bin/httpc_core.tmp bin/httpc_core

wasm: wasm/httpc_core.wasm

wasm/httpc_core.wasm: src/httpc_core.c
	@mkdir -p wasm
	$(WASM_CC) $(WFLAGS) -Wl,--no-entry -Wl,--export-dynamic -Wl,--gc-sections src/httpc_core.c -o wasm/httpc_core.wasm.tmp && mv -f wasm/httpc_core.wasm.tmp wasm/httpc_core.wasm
	@chmod 644 wasm/httpc_core.wasm

test: native wasm
	@echo "=== checking -O0 == -O3 == wasm32-simd128 bit-exact parity ==="
	@$(CC) -O0 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -DHTTPC_NATIVE_MAIN src/httpc_core.c -o /tmp/httpc_core_o0_check
	@O0=$$(/tmp/httpc_core_o0_check verify); \
	 O3=$$(./bin/httpc_core verify); \
	 WASM=$$(node -e 'import("./src/core_wasm.mjs").then(m=>{const r=m.loadHttpcCoreWasm().selftest();console.log(r.status+" "+r.selftest_hash);})'); \
	 rm -f /tmp/httpc_core_o0_check; \
	 test "$$O0" = "$$O3" || (echo "o0 != o3"; exit 1); \
	 O3_HASH=$$(printf '%s' "$$O3" | node -e 'const fs=require("fs");const o=JSON.parse(fs.readFileSync(0,"utf8"));console.log(o.status+" "+o.selftest_hash);'); \
	 test "$$O3_HASH" = "$$WASM" || (echo "native != wasm: $$O3_HASH vs $$WASM"; exit 1); \
	 echo "parity pass: $$WASM"
	@npm test

clean:
	rm -f bin/httpc_core

.PHONY: laws
laws: laws/sl2_transport.c laws/sl2_transport.inc
	@set -eu; d=$$(mktemp -d); trap 'rm -rf "$$d"' EXIT; \
	 cc -std=c11 -Wall -Wextra -Werror -ffp-contract=off -O3 -Ilaws laws/sl2_transport.c -o "$$d/o3" -lm; \
	 cc -std=c11 -Wall -Wextra -Werror -ffp-contract=off -O0 -Ilaws laws/sl2_transport.c -o "$$d/o0" -lm; \
	 cc -std=c11 -Wall -Wextra -Werror -ffp-contract=off -O2 -DGLEAN_TRUE -Ilaws laws/sl2_transport.c -o "$$d/true" -lm; \
	 O3=$$("$$d/o3"); O0=$$("$$d/o0"); TR=$$("$$d/true" 2>"$$d/w.txt"); \
	 test "$$O3" = "$$O0" && test "$$O3" = "$$TR"; \
	 grep -Eq '^[0-9]+ numbers were asked for and 0 of them were wrong$$' "$$d/w.txt"; \
	 echo "$$O3"
