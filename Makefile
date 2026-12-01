# =============================================================================
# Aegis eBPF Runtime Security Shield - Build & Operations Makefile
# =============================================================================

CLANG       ?= clang
BPFTOOL     ?= bpftool
GO          ?= go
ARCH        := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/' | sed 's/arm64/arm64/')

BUILD_DIR   := build
BPF_SRC     := bpf/shield.c
BPF_OBJ     := $(BUILD_DIR)/shield.bpf.o
VMLINUX_H   := bpf/vmlinux.h
BINARY      := $(BUILD_DIR)/aegis-shield

BPF_CFLAGS  := -O2 -g -Wall -Wextra -Wno-unused-parameter -Wno-missing-declarations -Werror \
               -target bpf \
               -D__TARGET_ARCH_$(ARCH) \
               -I./bpf \
               -I./bpf/headers

.PHONY: all vmlinux bpf build test clean install run audit demo verify-lsm tidy

all: bpf build

## Generate vmlinux.h from the running Linux kernel's BTF
vmlinux:
	@if [ ! -f /sys/kernel/btf/vmlinux ]; then \
		echo "ERROR: /sys/kernel/btf/vmlinux not found. Ensure CONFIG_DEBUG_INFO_BTF=y."; \
		exit 1; \
	fi
	@echo "[*] Generating $(VMLINUX_H) from /sys/kernel/btf/vmlinux..."
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX_H)

## Compile the eBPF CO-RE C kernel shield program
bpf: $(VMLINUX_H)
	@mkdir -p $(BUILD_DIR)
	@echo "[*] Compiling eBPF CO-RE shield ($(ARCH)) -> $(BPF_OBJ)..."
	$(CLANG) $(BPF_CFLAGS) -c $(BPF_SRC) -o $(BPF_OBJ)
	@command -v llvm-strip >/dev/null 2>&1 && llvm-strip -g $(BPF_OBJ) || true
	@echo "[+] Built $(BPF_OBJ) successfully."

$(VMLINUX_H):
	@$(MAKE) vmlinux

## Resolve Go dependencies
tidy:
	$(GO) mod tidy

## Build the Go userspace control plane binary
build:
	@mkdir -p $(BUILD_DIR)
	@echo "[*] Building Go userspace daemon -> $(BINARY)..."
	$(GO) build -trimpath -o $(BINARY) ./cmd/aegis-shield
	@echo "[+] Built $(BINARY) successfully."

## Run Go unit tests with race detector
test:
	@echo "[*] Running unit tests..."
	$(GO) test -v -race ./...

## Check host kernel BPF LSM and BTF capabilities
verify-lsm:
	@bash scripts/verify_lsm.sh

## Run in ENFORCE mode (requires root / CAP_BPF + CAP_SYS_ADMIN)
run: all
	sudo ./$(BINARY) --config configs/policy.yaml --mode enforce

## Run in AUDIT (monitor-only) mode
audit: all
	sudo ./$(BINARY) --config configs/policy.yaml --mode audit

## Run cross-platform safe simulation mode (no root or eBPF required)
demo: build
	./$(BINARY) --config configs/policy.yaml --simulate

## Install binary, BPF object, policy, and systemd unit
install: all
	sudo install -Dm755 $(BINARY) /usr/local/bin/aegis-shield
	sudo install -Dm644 $(BPF_OBJ) /usr/local/lib/aegis-shield/shield.bpf.o
	sudo install -Dm644 configs/policy.yaml /etc/aegis-shield/policy.yaml
	sudo install -Dm644 deploy/aegis-shield.service /etc/systemd/system/aegis-shield.service
	sudo mkdir -p /var/log/aegis-shield
	sudo systemctl daemon-reload
	@echo "[+] Installed Aegis Shield. Start with: sudo systemctl enable --now aegis-shield"

clean:
	rm -rf $(BUILD_DIR) $(VMLINUX_H)
