#!/usr/bin/env bash
# Verifies Linux kernel support for eBPF CO-RE (BTF) and BPF LSM synchronous blocking.
set -euo pipefail

echo "==================================================================="
echo "  Aegis eBPF Runtime Security Shield - Kernel Capability Check"
echo "==================================================================="

KVER="$(uname -r)"
echo "[*] Kernel Version : $KVER"

if [ -f /sys/kernel/btf/vmlinux ]; then
    echo "[+] Kernel BTF     : AVAILABLE (/sys/kernel/btf/vmlinux)"
else
    echo "[-] Kernel BTF     : MISSING (CONFIG_DEBUG_INFO_BTF=y is required)"
    exit 1
fi

if [ -f /sys/kernel/security/lsm ]; then
    LSM_LIST="$(cat /sys/kernel/security/lsm)"
    echo "[*] Active LSMs    : $LSM_LIST"
    if echo ",$LSM_LIST," | grep -q ",bpf,"; then
        echo "[+] BPF LSM        : ENABLED (Synchronous pre-syscall -EPERM blocking supported!)"
    else
        echo "[!] BPF LSM        : NOT ENABLED (Will run in Tracepoint + SIGKILL fallback mode)"
        echo ""
        echo "    To enable BPF LSM on Ubuntu/Debian/Fedora:"
        echo "      1. Edit /etc/default/grub and append 'bpf' to lsm= in GRUB_CMDLINE_LINUX:"
        echo "         GRUB_CMDLINE_LINUX=\"lsm=${LSM_LIST},bpf\""
        echo "      2. Run: sudo update-grub   (or sudo grub2-mkconfig -o /boot/grub2/grub.cfg)"
        echo "      3. Reboot and re-run: bash scripts/verify_lsm.sh"
    fi
else
    echo "[!] /sys/kernel/security/lsm not readable."
fi
echo "==================================================================="
