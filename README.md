# Aegis — eBPF Runtime Security Shield & Rogue-Agent Monitor

**Aegis** is a kernel-level Linux runtime security shield and rogue AI agent monitor powered by **eBPF CO-RE (Compile Once – Run Everywhere)**, **BPF LSM (Linux Security Modules)**, and a **Go behavioral anomaly engine**.

It sits deep inside the Linux kernel and watches every critical action processes take — **synchronously blocking (`-EPERM`) or killing (`SIGKILL`)** any prompt-injected local AI agent, malicious MCP tool, or virus the instant it tries to steal secret files (`.ssh`, `.env`, `.aws`, `/etc/shadow`, browser credentials), exfiltrate data over the network, or execute an active kernel/process exploit.

---

## Why Aegis?

Modern developer workstations and Linux servers increasingly run autonomous **local AI agents** (Claude Code, Codex, Cursor, Aider, AutoGPT, LangChain, CrewAI, MCP servers, Ollama agents) that can execute shell commands, read files, and call external APIs. If an agent suffers a **prompt injection** or runs a compromised tool/package, traditional antivirus or firewall rules often miss it because the agent uses legitimate tools (`python3`, `node`, `bash`, `curl`).

Aegis solves this **inside the Linux kernel**:

- **Zero-Bypass Kernel Interception (BPF LSM):** Hooks `lsm/file_open`, `lsm/socket_connect`, and `lsm/bprm_check_security` inside the Linux VFS and network stack. Symlinks (`ln -s ~/.ssh/id_rsa /tmp/readme.txt`) and path traversal (`../../.ssh/id_rsa`) cannot bypass it because the kernel resolves the real `dentry` before calling Aegis.
- **Automatic Process-Tree Taint Inheritance:** When an AI agent spawns a child process (`python3 -> sh -> cat -> curl`), Aegis tracks the lineage inside the kernel (`sched_process_fork`) and propagates taint flags to every descendant automatically.
- **Read-then-Exfil Blocking:** If a tracked agent touches a sensitive file and any process in its tree tries to open an outbound socket to an untrusted external IP (or Cloud IMDS `169.254.169.254`), the connection is blocked before a single packet leaves the machine.
- **Active Exploit Detection:** Monitors syscalls for fileless ELF execution (`memfd_create`, `/tmp`, `/dev/shm`), process memory injection (`ptrace`), unauthorized kernel module rootkits (`init_module` / `finit_module`), privilege escalation (`setuid(0)`), and container escapes (`unshare`).
- **Graceful Fallback Across Linux Kernels:** Uses **BPF LSM** (`-EPERM` synchronous denial) when available, and automatically falls back to **Tracepoints + `bpf_send_signal(SIGKILL)`** on kernels where BPF LSM is not yet enabled.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Kernel["Linux Kernel Space (bpf/shield.c — eBPF CO-RE)"]
        LSM["BPF LSM Hooks<br/>file_open / socket_connect / bprm_check_security"]
        TP["Syscall & Sched Tracepoints<br/>fork / exit / openat / connect / execve<br/>memfd_create / ptrace / init_module / setuid / unshare"]
        MAPS["BPF Maps (O(1) Lookups)<br/>sensitive_files, sensitive_dirs, tracked_agents,<br/>allowed/blocked LPM Tries, blocked_pids"]
        RB["Lock-Free BPF Ring Buffer (4 MiB)"]
        LSM --> MAPS
        TP --> MAPS
        MAPS -->|"-EPERM / SIGKILL"| BLOCK["Instant In-Kernel Block"]
        LSM --> RB
        TP --> RB
    end

    subgraph Userspace["Userspace Control Plane (Go — cmd/aegis-shield)"]
        LOAD["eBPF Loader & Policy Sync<br/>(cilium/ebpf)"]
        ENG["Rogue-Agent Behavioral Engine<br/>Lineage + Risk Score + Exfil Correlation"]
        ALERTS["CLI Shield Console<br/>JSONL Audit Log + Webhooks + /metrics"]
        RB --> ENG
        ENG -->|"Quarantine Rogue PID"| MAPS
        ENG --> ALERTS
        LOAD -->|"configs/policy.yaml"| MAPS
    end
```

### Repository Structure

```text
eBPF-Runtime-Security-Shield/
├── bpf/
│   ├── headers/common.h          # ABI-stable structs & constants shared by C and Go
│   └── shield.c                  # eBPF CO-RE kernel program (LSM + Tracepoints + RingBuf)
├── cmd/aegis-shield/main.go      # CLI entrypoint & daemon lifecycle
├── configs/policy.yaml           # Customizable security policy (secrets, agents, egress, thresholds)
├── internal/
│   ├── config/                   # YAML policy loader, CIDR parser, validation + unit tests
│   ├── ebpf/                     # cilium/ebpf loader, LSM auto-detection, ringbuf decoder
│   ├── monitor/                  # /proc/<pid> cmdline & ancestor lineage enrichment
│   ├── detector/                 # Behavioral anomaly engine, risk scoring, exfil correlation + tests
│   ├── alerts/                   # Live colorized CLI output, JSONL logs, webhooks, /metrics
│   └── simulator/                # Safe dry-run simulation mode (--simulate)
├── scripts/
│   ├── setup.sh                  # Installs clang, llvm, libbpf, bpftool on Ubuntu/Debian/Fedora/Arch
│   ├── verify_lsm.sh             # Checks kernel BTF & BPF LSM availability
│   └── simulate_attacks.sh       # Safe live attack harness using disposable dummy secrets
├── deploy/
│   ├── aegis-shield.service      # Hardened systemd service unit
│   └── Dockerfile                # Multi-stage Linux container build
├── Makefile                      # One-command build, test, run, and install targets
└── .github/workflows/ci.yml      # Automated Ubuntu CI compiling eBPF C + Go tests
```

---

## Prerequisites

### For Live Linux Protection (Recommended)
- **OS:** Linux (Ubuntu 22.04+, Debian 12+, Fedora 38+, Arch, or any distro with **Linux kernel 5.8+**)
- **Kernel BTF enabled:** `/sys/kernel/btf/vmlinux` must exist (`CONFIG_DEBUG_INFO_BTF=y`, enabled by default on modern distros)
- **Privileges:** `root` (`sudo`) or `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_ADMIN`
- **Build tools:** `clang`, `llvm`, `libbpf-dev`, `bpftool`, `make`, and **Go 1.22+**

### For Safe Dry-Run Testing (Linux, macOS, or Windows)
- Only **Go 1.22+** is required to run `--simulate` mode and unit tests!

---

## Step-by-Step Quick Start (How to Use This Program)

### Step 1: Clone the Repository

```bash
git clone https://github.com/786Lala/eBPF-Runtime-Security-Shield.git
cd eBPF-Runtime-Security-Shield
```

### Step 2: Check Kernel Capabilities (Linux)

```bash
bash scripts/verify_lsm.sh
```

This checks:
1. Whether `/sys/kernel/btf/vmlinux` is available (required for eBPF CO-RE).
2. Whether `bpf` is active in `/sys/kernel/security/lsm` (required for **synchronous `-EPERM` blocking**).

> **Note:** If BPF LSM is not yet enabled on your Linux distro, Aegis still works automatically using **Tracepoint + `SIGKILL` fallback mode**! To enable full synchronous BPF LSM blocking, follow the [Enabling BPF LSM](#enabling-bpf-lsm-for-synchronous-blocking) section below.

### Step 3: Install Build Dependencies & Compile

```bash
# 1. Install clang, llvm, libbpf-dev, bpftool (Ubuntu/Debian/Fedora/Arch)
bash scripts/setup.sh

# 2. Download Go modules
make tidy

# 3. Generate vmlinux.h from your kernel, compile bpf/shield.c, and build aegis-shield
make all
```

This produces:
- `build/shield.bpf.o` — Compiled eBPF CO-RE kernel bytecode
- `build/aegis-shield` — Standalone Go userspace control plane binary

### Step 4: Run the Shield!

Aegis supports **four operating modes**:

#### 1. Safe Simulation Mode (Try First — Works on Any OS, No Root Required)
Replays 6 realistic rogue-agent & exploit scenarios through the live behavioral engine without touching your kernel or real files:

```bash
./build/aegis-shield --config configs/policy.yaml --simulate
```

#### 2. Audit Mode (Observe & Alert Without Blocking — Best First Run on Linux)
Loads the real eBPF kernel programs, logs every secret access, exfiltration attempt, and exploit, but does **not** block processes while you tune `configs/policy.yaml`:

```bash
sudo ./build/aegis-shield --config configs/policy.yaml --mode audit
```

#### 3. Enforce Mode (Real-Time Blocking — Recommended for Daily Use)
Synchronously blocks (`-EPERM`) secret theft, IMDS SSRF, tainted data exfiltration, and fileless execution inside the Linux kernel:

```bash
sudo ./build/aegis-shield --config configs/policy.yaml --mode enforce
```

#### 4. Kill Mode (Maximum Lockdown)
Blocks malicious syscalls **and** immediately terminates (`SIGKILL`) any rogue AI agent or exploit process whose risk score exceeds `kill_threshold` (default `80/100`):

```bash
sudo ./build/aegis-shield --config configs/policy.yaml --mode kill
```

---

## Testing Aegis Against Safe Simulated Attacks (Live Linux)

Once Aegis is running in Terminal 1 (`sudo ./build/aegis-shield --config configs/policy.yaml --mode enforce`), open Terminal 2 and run the built-in safe attack test harness:

```bash
bash scripts/simulate_attacks.sh
```

> **Safety Guarantee:** `scripts/simulate_attacks.sh` creates disposable dummy files inside `/tmp/aegis-sim-vault/` and cleans them up on exit. Your real SSH keys, AWS credentials, and `.env` files are **never touched**.

It tests 5 real kernel-intercepted attacks:
1. **Direct Secret Theft:** A `python3` process tries to read a dummy `.env` file -> **Blocked (`-EPERM`)**.
2. **Symlink Bypass Evasion:** Opens `/tmp/aegis-sim-vault/innocent_readme.txt` symlinked to `.ssh/id_rsa` -> **Blocked by VFS LSM (`-EPERM`)**.
3. **Cloud Metadata SSRF:** Connects to AWS/GCP IMDS `169.254.169.254:80` -> **Blocked by LPM Trie (`-EPERM`)**.
4. **Fileless Malware Staging:** Calls `os.memfd_create('rogue_stage2_elf')` -> **Flagged as `AEGIS-EXPLOIT-MEMFD`**.
5. **Read-then-Exfil Chain:** Touches a secret file, then opens a socket to an external IP `93.184.216.34:443` -> **Blocked as `AEGIS-EXFIL-001`**.

### Example Terminal Output

```text
=============================================================================
  AEGIS eBPF RUNTIME SECURITY SHIELD & ROGUE-AGENT MONITOR  (v1.0.0)
=============================================================================
  Engine Mode : LIVE KERNEL BPF LSM (Synchronous -EPERM Blocking | Mode: enforce)
  Protected   : 33 secret files | 9 secret dirs | 15 AI agent profiles
  Telemetry   : http://127.0.0.1:9109/health  |  http://127.0.0.1:9109/metrics
=============================================================================

14:52:10.412 [BLOCKED] [CRITICAL] (AEGIS-SECRET-001 | Risk 65/100)
  Event:    Process python3 (PID 14205) attempted to open protected secret ".../developer/.ssh/id_rsa"
  Process:  comm=python3 pid=14205 ppid=14200 uid=1000 root_agent=14200
  Cmdline:  python3 rogue_agent.py --mcp
  Signals:  tracked_ai_agent

14:52:11.615 [BLOCKED] [CRITICAL] (AEGIS-EXFIL-001 | Risk 100/100)
  Event:    Active secret exfiltration attempt by curl (PID 14209) -> 185.220.101.42:443
  Process:  comm=curl pid=14209 ppid=14205 uid=1000 root_agent=14200
  Signals:  dst=185.220.101.42:443, recent_secret=.../developer/.ssh/id_rsa, quarantined_in_kernel
```

---

## CLI Reference

| Flag | Default | Description |
|------|---------|-------------|
| `--config <path>` | `configs/policy.yaml` | Path to YAML security policy file |
| `--mode <mode>` | *(from policy)* | Override enforcement mode: `audit`, `enforce`, or `kill` |
| `--bpf-obj <path>` | `build/shield.bpf.o` | Path to compiled eBPF ELF object |
| `--audit-log <path>` | `/var/log/aegis-shield/events.jsonl` | Path to structured JSONL forensic audit log |
| `--metrics <addr>` | `127.0.0.1:9109` | HTTP listen address for `/health` and Prometheus `/metrics` |
| `--json` | `false` | Emit raw JSON findings to stdout (for SIEM/FluentBit pipelines) |
| `--simulate` | `false` | Run built-in safe simulation without loading kernel eBPF programs |
| `--version` | `false` | Print version and exit |

---

## Customizing Your Security Policy (`configs/policy.yaml`)

You do **not** need to recompile the eBPF C code to update protection rules. Simply edit `configs/policy.yaml` and restart `aegis-shield`:

- **`sensitive_files` & `sensitive_dirs`:** Add project-specific secret files (e.g., `prod.pem`, `stripe.key`, `vault.db`) or folders (e.g., `.stripe`, `private-keys`).
- **`ai_agents.comms` & `cmdline_markers`:** Add any local AI agent runtime binary you use (`claude`, `codex`, `cursor`, `aider`, `ollama`, `mcp-server`, `python3`, `node`).
  - Tip: If you want normal Python scripts to run unrestricted and only enforce strict blocking on confirmed AI agents, set `strict_comm_matching: false` and rely on `cmdline_markers`.
- **`trusted_comms`:** Exempt legitimate system daemons (`sshd`, `sudo`, `systemd`) from secret-file blocking so you never lock yourself out of your machine.
- **`network.allowed_egress` / `blocked_egress`:** Configure IPv4 CIDRs loaded directly into kernel **LPM Tries** (`BPF_MAP_TYPE_LPM_TRIE`).
- **`webhook_url`:** Paste a Slack, Discord, or SIEM webhook URL to receive real-time push alerts on `HIGH` and `CRITICAL` events.

---

## Enabling BPF LSM for Synchronous Blocking

Check if BPF LSM is already enabled:

```bash
cat /sys/kernel/security/lsm
```

If `bpf` is **not** in the comma-separated list (e.g., it shows `lockdown,capability,yama,apparmor`):

1. Edit `/etc/default/grub` and append `bpf` to the `lsm=` parameter in `GRUB_CMDLINE_LINUX`:
   ```bash
   GRUB_CMDLINE_LINUX="lsm=lockdown,capability,yama,apparmor,bpf"
   ```
2. Regenerate GRUB config:
   ```bash
   # Ubuntu / Debian
   sudo update-grub

   # Fedora / RHEL
   sudo grub2-mkconfig -o /boot/grub2/grub.cfg
   ```
3. Reboot and verify:
   ```bash
   bash scripts/verify_lsm.sh
   ```

---

## Running as a Background `systemd` Service

Install the binary, eBPF object, policy file, and hardened `systemd` unit:

```bash
make install
sudo systemctl enable --now aegis-shield

# View live alerts from the service
sudo journalctl -u aegis-shield -f

# Check health & live metrics
curl -s http://127.0.0.1:9109/health | jq
curl -s http://127.0.0.1:9109/metrics
```

---

## Detection Rules Reference

| Rule ID | Trigger | Kernel Hook | Default Action (`enforce`) |
|---------|---------|-------------|----------------------------|
| `AEGIS-SECRET-001` | Tracked AI agent opens a protected secret file/directory | `lsm/file_open` / `sys_enter_openat` | **BLOCKED (`-EPERM`)** |
| `AEGIS-RECON-002` | Rapid harvesting of multiple sensitive files within window | `lsm/file_open` + Userspace | **BLOCKED + Quarantined** |
| `AEGIS-EXFIL-001` | Tainted agent connects to untrusted external IP or C2 port | `lsm/socket_connect` / `sys_enter_connect` | **BLOCKED (`-EPERM`)** |
| `AEGIS-EXFIL-002` | Cross-process Read-then-Exfil correlation in agent tree | `socket_connect` + Userspace | **BLOCKED + Quarantined** |
| `AEGIS-SSRF-IMDS` | Agent connects to cloud metadata (`169.254.169.254`) | `lsm/socket_connect` (LPM Trie) | **BLOCKED (`-EPERM`)** |
| `AEGIS-EXPLOIT-FILELESS` | Execution from `/tmp/`, `/dev/shm/`, `memfd:`, `/proc/self/fd/` | `lsm/bprm_check_security` / `execve` | **BLOCKED (`-EPERM`)** |
| `AEGIS-EXPLOIT-MEMFD` | Fileless payload staging via `memfd_create()` | `sys_enter_memfd_create` | **ALERT / KILLED (`kill`)** |
| `AEGIS-EXPLOIT-PTRACE` | Memory injection / credential dump via `ptrace()` | `sys_enter_ptrace` | **KILLED (`SIGKILL`)** |
| `AEGIS-EXPLOIT-ROOTKIT` | Unauthorized kernel module load (`init_module` / `finit_module`) | `sys_enter_*init_module` | **KILLED (`SIGKILL`)** |
| `AEGIS-EXPLOIT-PRIVESC` | Unexpected `setuid(0)` from unprivileged process | `sys_enter_setuid` | **ALERT / KILLED (`kill`)** |
| `AEGIS-EXPLOIT-ESCAPE` | Container namespace manipulation via `unshare()` | `sys_enter_unshare` | **ALERT + Risk Escalation** |
| `AEGIS-AGENT-LOTL` | AI agent spawns living-off-the-land tool (`nc`, `curl`, `socat`, `nsenter`) | `bprm_check_security` + Userspace | **ALERT / Quarantined** |

---

## Development & Running Tests

```bash
# Run unit tests with Go race detector
make test

# Clean build artifacts
make clean
```

---

## Troubleshooting

- **`ERROR: /sys/kernel/btf/vmlinux not found`**: Your Linux kernel was compiled without `CONFIG_DEBUG_INFO_BTF=y`. Upgrade to a standard modern distro kernel (Ubuntu 22.04+, Debian 12+, Fedora 38+) or enable `CONFIG_DEBUG_INFO_BTF=y` in custom WSL2/kernel configs.
- **`removing memlock rlimit: operation not permitted`**: Run with `sudo` or grant `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, and `CAP_SYS_RESOURCE`.
- **WSL2 Note**: Default Microsoft WSL2 kernels may not include `CONFIG_BPF_LSM=y` or `CONFIG_DEBUG_INFO_BTF=y`. On WSL2 without BTF, you can run `--simulate` directly, or build a WSL2 kernel with `CONFIG_DEBUG_INFO_BTF=y` and `CONFIG_BPF_LSM=y` (or test inside an Ubuntu VM / Multipass / Lima / Linux cloud instance).
- **Legitimate script blocked?**: Switch to `--mode audit` to observe which binary triggered the block, then either add the binary to `trusted_comms` or set `ai_agents.strict_comm_matching: false` in `configs/policy.yaml`.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
