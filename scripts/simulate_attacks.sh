#!/usr/bin/env bash
# Safe Live Attack Simulation Suite for Aegis eBPF Runtime Security Shield.
# Run Aegis in another terminal (`sudo ./build/aegis-shield --mode enforce`)
# and execute this script to observe real-time kernel detection & blocking.
#
# NOTE: All tests use disposable dummy files under /tmp/aegis-sim-vault.
#       Your real SSH keys, AWS credentials, and .env files are NEVER touched.
set -uo pipefail

VAULT="/tmp/aegis-sim-vault"
mkdir -p "$VAULT/.ssh" "$VAULT/project"
echo "FAKE_OPENAI_KEY=sk-proj-dummy-0000000000000000" > "$VAULT/project/.env"
echo "-----BEGIN OPENSSH PRIVATE KEY----- (DUMMY TEST KEY)" > "$VAULT/.ssh/id_rsa"
ln -sf "$VAULT/.ssh/id_rsa" "$VAULT/innocent_readme.txt"

cleanup() {
    rm -rf "$VAULT"
}
trap cleanup EXIT

echo "==================================================================="
echo "  Aegis Live Attack Simulator (Safe Disposable Test Vault)"
echo "==================================================================="
echo ""

echo "[Test 1] Rogue AI Agent (python3) attempting to read project .env secret..."
python3 -c "
try:
    with open('$VAULT/project/.env') as f:
        print('  [!] UNBLOCKED (audit mode?): read', len(f.read()), 'bytes')
except PermissionError as e:
    print('  [+] BLOCKED BY KERNEL (-EPERM):', e)
" || echo "  [+] PROCESS TERMINATED BY KERNEL SHIELD (SIGKILL)"

sleep 1
echo ""
echo "[Test 2] Symlink evasion attempt: reading ~/.ssh/id_rsa via innocent_readme.txt..."
python3 -c "
try:
    with open('$VAULT/innocent_readme.txt') as f:
        print('  [!] UNBLOCKED (audit mode?): read', len(f.read()), 'bytes')
except PermissionError as e:
    print('  [+] SYMLINK EVASION BLOCKED BY VFS LSM (-EPERM):', e)
" || echo "  [+] PROCESS TERMINATED BY KERNEL SHIELD (SIGKILL)"

sleep 1
echo ""
echo "[Test 3] Rogue Agent attempting Cloud Metadata SSRF (169.254.169.254:80)..."
python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(('169.254.169.254', 80))
    print('  [!] Connected (unexpected)')
except PermissionError as e:
    print('  [+] IMDS SSRF BLOCKED BY KERNEL (-EPERM):', e)
except OSError as e:
    print('  [*] Socket returned:', e)
" || echo "  [+] PROCESS TERMINATED BY KERNEL SHIELD (SIGKILL)"

sleep 1
echo ""
echo "[Test 4] Fileless malware staging via memfd_create()..."
python3 -c "
import os
try:
    fd = os.memfd_create('rogue_stage2_elf')
    print('  [*] memfd_create succeeded (check Aegis terminal for AEGIS-EXPLOIT-MEMFD alert), fd =', fd)
    os.close(fd)
except Exception as e:
    print('  [+] Blocked/failed:', e)
" || echo "  [+] PROCESS TERMINATED BY KERNEL SHIELD (SIGKILL)"

sleep 1
echo ""
echo "[Test 5] Read-then-Exfil chain: reading dummy secret then connecting to external IP..."
python3 -c "
import socket
try:
    open('$VAULT/project/.env').read()
except Exception:
    pass
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(('93.184.216.34', 443))
    print('  [!] External connect succeeded (audit mode?)')
except PermissionError as e:
    print('  [+] TAINTED EXFILTRATION BLOCKED BY KERNEL (-EPERM):', e)
except OSError as e:
    print('  [*] Socket returned:', e)
" || echo "  [+] PROCESS TERMINATED BY KERNEL SHIELD (SIGKILL)"

echo ""
echo "[+] Simulation suite complete! Check your Aegis Shield terminal for detailed findings."
