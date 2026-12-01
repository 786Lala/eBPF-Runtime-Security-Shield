#!/usr/bin/env bash
# Installs build dependencies for Aegis eBPF Runtime Security Shield on Linux.
set -euo pipefail

echo "[*] Detecting Linux distribution..."
if [ -f /etc/os-release ]; then
    . /etc/os-release
    DISTRO="${ID:-unknown}"
else
    DISTRO="unknown"
fi

case "$DISTRO" in
    ubuntu|debian|pop|kali)
        echo "[*] Installing eBPF toolchain via apt..."
        sudo apt-get update
        sudo apt-get install -y \
            clang llvm libbpf-dev libelf-dev zlib1g-dev \
            build-essential pkg-config linux-tools-common \
            "linux-tools-$(uname -r)" || sudo apt-get install -y bpftool || true
        ;;
    fedora|rhel|centos|rocky|almalinux)
        echo "[*] Installing eBPF toolchain via dnf..."
        sudo dnf install -y \
            clang llvm libbpf-devel elfutils-libelf-devel zlib-devel \
            bpftool make gcc
        ;;
    arch|manjaro)
        echo "[*] Installing eBPF toolchain via pacman..."
        sudo pacman -Sy --noconfirm clang llvm libbpf bpf make gcc
        ;;
    *)
        echo "[!] Unsupported distro ($DISTRO). Please manually install: clang, llvm, libbpf-dev, bpftool, go >= 1.22."
        exit 1
        ;;
esac

if ! command -v go >/dev/null 2>&1; then
    echo "[!] Go >= 1.22 is not installed. Install it from https://go.dev/dl/ or your package manager."
    exit 1
fi

echo "[+] Toolchain installed:"
clang --version | head -n 1
go version
command -v bpftool >/dev/null 2>&1 && bpftool version || echo "[!] bpftool not on PATH (check /usr/sbin/bpftool)"
echo "[*] Next step: run 'make tidy && make all'"
