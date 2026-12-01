// SPDX-License-Identifier: MIT
// Shared constants, enums, and ABI-stable structs between eBPF kernel code
// (bpf/shield.c) and Go userspace (internal/ebpf/types.go).

#ifndef __AEGIS_COMMON_H__
#define __AEGIS_COMMON_H__

// Fallback kernel/C constants not emitted into vmlinux.h
#ifndef NULL
#define NULL ((void *)0)
#endif

#ifndef EPERM
#define EPERM 1
#endif

#ifndef SIGKILL
#define SIGKILL 9
#endif

#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef AF_INET6
#define AF_INET6 10
#endif

#ifndef PTRACE_PEEKTEXT
#define PTRACE_PEEKTEXT 1
#endif
#ifndef PTRACE_PEEKDATA
#define PTRACE_PEEKDATA 2
#endif
#ifndef PTRACE_POKETEXT
#define PTRACE_POKETEXT 4
#endif
#ifndef PTRACE_POKEDATA
#define PTRACE_POKEDATA 5
#endif
#ifndef PTRACE_GETREGS
#define PTRACE_GETREGS 12
#endif
#ifndef PTRACE_SETREGS
#define PTRACE_SETREGS 13
#endif
#ifndef PTRACE_ATTACH
#define PTRACE_ATTACH 16
#endif
#ifndef PTRACE_SEIZE
#define PTRACE_SEIZE 0x4206
#endif

// Fixed buffer sizes (powers of 2 for verifier-safe masking)
#define TASK_COMM_LEN 16
#define MAX_NAME_LEN  64
#define MAX_PATH_LEN  128

// Enforcement modes
#define MODE_AUDIT   0
#define MODE_ENFORCE 1
#define MODE_KILL    2

// Event types streamed over BPF ringbuf
#define EVENT_SECRET_OPEN      1
#define EVENT_NET_CONNECT      2
#define EVENT_EXEC             3
#define EVENT_FILELESS_MEMFD   4
#define EVENT_PTRACE_INJECT    5
#define EVENT_KMODULE_LOAD     6
#define EVENT_PRIV_ESCALATION  7
#define EVENT_NS_ESCAPE        8
#define EVENT_EXFIL_BLOCKED    9

// Enforcement actions taken in-kernel
#define ACTION_AUDIT   0
#define ACTION_ALERT   1
#define ACTION_BLOCKED 2
#define ACTION_KILLED  3

// Severity levels
#define SEV_INFO     1
#define SEV_LOW      2
#define SEV_MEDIUM   3
#define SEV_HIGH     4
#define SEV_CRITICAL 5

// Per-process / agent tree taint bitmask
#define TAINT_NONE            0x00
#define TAINT_TRACKED_AGENT   0x01
#define TAINT_READ_SECRET     0x02
#define TAINT_SUSPICIOUS_EXEC 0x04
#define TAINT_EXFIL_ATTEMPT   0x08
#define TAINT_BLOCKED_PID     0x10

// Runtime configuration populated by userspace into runtime_cfg[0]
struct shield_config {
    __u32 mode;                 // MODE_AUDIT | MODE_ENFORCE | MODE_KILL
    __u32 lsm_active;           // 1 if BPF LSM hooks are attached, 0 if tracepoint-only
    __u32 block_tainted_egress; // 1 to block external egress after secret access
    __u32 block_imds;           // 1 to block 169.254.169.254 metadata SSRF
    __u32 block_fileless_exec;  // 1 to block /tmp, /dev/shm, memfd execs
    __u32 block_ptrace;         // 1 to block ptrace injection
    __u32 block_kmodule;        // 1 to alert/kill on init_module/finit_module
    __u32 strict_agent_mode;    // 1 to treat configured comms strictly as AI agents
    __u32 shield_pid;           // PID of aegis-shield daemon itself (self-exclusion)
    __u32 _pad;
};

// Hash map key for sensitive filenames & directory names (exact 64 bytes)
struct name_key {
    char name[MAX_NAME_LEN];
};

// Hash map key for process comm (exact 16 bytes)
struct comm_key {
    char comm[TASK_COMM_LEN];
};

// Scratch path buffer stored in PERCPU_ARRAY to keep BPF stack < 512 bytes
struct path_buf {
    char buf[MAX_PATH_LEN];
};

// IPv4 Longest-Prefix-Match (LPM) trie key for CIDR egress rules
struct lpm_ipv4_key {
    __u32 prefixlen; // 0..32
    __u32 addr;      // IPv4 address in network byte order
};

// Kernel-tracked process / AI agent lineage & taint state
struct agent_state {
    __u32 root_agent_pid;
    __u32 taint_flags;
    __u32 secret_access_cnt;
    __u32 exec_cnt;
    __u64 first_seen_ns;
    __u64 last_secret_ns;
};

// Ring buffer telemetry event (exact 400 bytes, 8-byte aligned, no implicit padding)
struct shield_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 tid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    __u32 root_agent_pid;
    __u32 event_type;
    __u32 action;
    __u32 severity;
    __u32 flags;
    __u32 dst_ip;
    __u16 dst_port;
    __u16 aux_u16;
    __u64 aux_u64;
    char  comm[TASK_COMM_LEN];
    char  filename[MAX_NAME_LEN];
    char  parent_dir[MAX_NAME_LEN];
    char  ancestor_dir[MAX_NAME_LEN];
    char  path[MAX_PATH_LEN];
};

#endif // __AEGIS_COMMON_H__
