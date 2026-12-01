// SPDX-License-Identifier: MIT
// Aegis eBPF Runtime Security Shield & Rogue-Agent Monitor (CO-RE)
//
// Kernel-space enforcement and anomaly telemetry using BPF LSM (synchronous
// pre-execution blocking via -EPERM) with automatic Tracepoint fallback
// (+ SIGKILL) for kernels without BPF LSM enabled.

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#include "vmlinux.h"
#pragma clang diagnostic pop
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "common.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

// ============================================================================
// BPF Maps
// ============================================================================

// Lock-free ring buffer streaming security events to userspace daemon
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22); // 4 MiB
} events SEC(".maps");

// Runtime policy toggles configured by Go control plane
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct shield_config);
} runtime_cfg SEC(".maps");

// Protected sensitive filenames (e.g., ".env", "id_rsa", "shadow", "credentials")
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, struct name_key);
    __type(value, __u32);
} sensitive_files SEC(".maps");

// Protected sensitive directory names (e.g., ".ssh", ".aws", ".kube", ".gnupg")
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct name_key);
    __type(value, __u32);
} sensitive_dirs SEC(".maps");

// Process comm names recognized as AI agents / automation runtimes
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct comm_key);
    __type(value, __u32);
} agent_comms SEC(".maps");

// Trusted OS daemons exempt from secret-file blocking (sshd, sudo, systemd...)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct comm_key);
    __type(value, __u32);
} trusted_comms SEC(".maps");

// Active AI agent process trees & kernel-level taint tracking (keyed by TGID)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, struct agent_state);
} tracked_agents SEC(".maps");

// Dynamically quarantined PIDs pushed from userspace anomaly engine
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u32);
} blocked_pids SEC(".maps");

// Allowed outbound IPv4 CIDRs for tracked agents (e.g., loopback, private LAN)
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 256);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_ipv4_key);
    __type(value, __u32);
} allowed_egress_lpm SEC(".maps");

// Explicitly blocked outbound IPv4 CIDRs (e.g., 169.254.169.254/32 IMDS, C2)
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 256);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_ipv4_key);
    __type(value, __u32);
} blocked_egress_lpm SEC(".maps");

// Suspicious outbound ports (reverse shells / C2)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 128);
    __type(key, __u16);
    __type(value, __u32);
} suspicious_ports SEC(".maps");

// Per-CPU scratch maps to keep stack usage minimal (< 256 bytes per program)
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct name_key);
} scratch_name SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct comm_key);
} scratch_comm SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct path_buf);
} scratch_path SEC(".maps");

// ============================================================================
// Internal Helpers
// ============================================================================

static __always_inline struct shield_config *get_config(void) {
    __u32 zero = 0;
    return bpf_map_lookup_elem(&runtime_cfg, &zero);
}

static __always_inline __u32 get_ppid(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task)
        return 0;
    return BPF_CORE_READ(task, real_parent, tgid);
}

static __always_inline int is_trusted_comm(void) {
    __u32 zero = 0;
    struct comm_key *ck = bpf_map_lookup_elem(&scratch_comm, &zero);
    if (!ck)
        return 0;
    __builtin_memset(ck, 0, sizeof(*ck));
    bpf_get_current_comm(ck->comm, sizeof(ck->comm));
    return bpf_map_lookup_elem(&trusted_comms, ck) != NULL;
}

static __always_inline int is_agent_comm(void) {
    __u32 zero = 0;
    struct comm_key *ck = bpf_map_lookup_elem(&scratch_comm, &zero);
    if (!ck)
        return 0;
    __builtin_memset(ck, 0, sizeof(*ck));
    bpf_get_current_comm(ck->comm, sizeof(ck->comm));
    return bpf_map_lookup_elem(&agent_comms, ck) != NULL;
}

static __always_inline int is_self_process(__u32 pid, struct shield_config *cfg) {
    if (cfg && cfg->shield_pid != 0 && pid == cfg->shield_pid)
        return 1;
    return 0;
}

// Look up or lazily register/inherit AI agent tracking state for the current TGID.
static __always_inline struct agent_state *get_or_track_agent(__u32 pid, __u32 ppid, struct shield_config *cfg) {
    struct agent_state *st = bpf_map_lookup_elem(&tracked_agents, &pid);
    if (st)
        return st;

    // Check if parent is already tracked -> inherit lineage & taint
    if (ppid != 0) {
        struct agent_state *parent_st = bpf_map_lookup_elem(&tracked_agents, &ppid);
        if (parent_st) {
            struct agent_state child_st = {};
            child_st.root_agent_pid = parent_st->root_agent_pid;
            child_st.taint_flags = parent_st->taint_flags | TAINT_TRACKED_AGENT;
            child_st.secret_access_cnt = parent_st->secret_access_cnt;
            child_st.exec_cnt = 0;
            child_st.first_seen_ns = bpf_ktime_get_ns();
            child_st.last_secret_ns = parent_st->last_secret_ns;
            bpf_map_update_elem(&tracked_agents, &pid, &child_st, BPF_ANY);
            return bpf_map_lookup_elem(&tracked_agents, &pid);
        }
    }

    // Check if current comm matches a configured AI agent profile
    if (cfg && cfg->strict_agent_mode && is_agent_comm()) {
        struct agent_state new_st = {};
        new_st.root_agent_pid = pid;
        new_st.taint_flags = TAINT_TRACKED_AGENT;
        new_st.secret_access_cnt = 0;
        new_st.exec_cnt = 0;
        new_st.first_seen_ns = bpf_ktime_get_ns();
        new_st.last_secret_ns = 0;
        bpf_map_update_elem(&tracked_agents, &pid, &new_st, BPF_ANY);
        return bpf_map_lookup_elem(&tracked_agents, &pid);
    }

    return NULL;
}

// Mark both current process and its root AI agent as having touched sensitive data.
static __always_inline void taint_agent_tree(__u32 pid, struct agent_state *st, __u32 flag) {
    __u64 now = bpf_ktime_get_ns();
    if (st) {
        st->taint_flags |= flag;
        if (flag & TAINT_READ_SECRET) {
            st->secret_access_cnt++;
            st->last_secret_ns = now;
        }
        __u32 root_pid = st->root_agent_pid;
        if (root_pid != 0 && root_pid != pid) {
            struct agent_state *root_st = bpf_map_lookup_elem(&tracked_agents, &root_pid);
            if (root_st) {
                root_st->taint_flags |= flag;
                if (flag & TAINT_READ_SECRET) {
                    root_st->secret_access_cnt++;
                    root_st->last_secret_ns = now;
                }
            }
        }
    } else {
        // Track previously untracked process once it accesses secrets
        struct agent_state new_st = {};
        new_st.root_agent_pid = pid;
        new_st.taint_flags = flag;
        new_st.secret_access_cnt = (flag & TAINT_READ_SECRET) ? 1 : 0;
        new_st.first_seen_ns = now;
        new_st.last_secret_ns = (flag & TAINT_READ_SECRET) ? now : 0;
        bpf_map_update_elem(&tracked_agents, &pid, &new_st, BPF_ANY);
    }
}

static __always_inline void fill_common_event(
    struct shield_event *ev,
    __u32 event_type,
    __u32 action,
    __u32 severity,
    __u32 flags,
    __u32 root_agent_pid
) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();

    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->pid = (__u32)(pid_tgid >> 32);
    ev->tid = (__u32)pid_tgid;
    ev->ppid = get_ppid();
    ev->uid = (__u32)uid_gid;
    ev->gid = (__u32)(uid_gid >> 32);
    ev->root_agent_pid = root_agent_pid;
    ev->event_type = event_type;
    ev->action = action;
    ev->severity = severity;
    ev->flags = flags;
    ev->dst_ip = 0;
    ev->dst_port = 0;
    ev->aux_u16 = 0;
    ev->aux_u64 = 0;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
}

static __always_inline int is_sensitive_name(struct name_key *nk) {
    return bpf_map_lookup_elem(&sensitive_files, nk) != NULL;
}

static __always_inline int is_sensitive_dir(struct name_key *nk) {
    return bpf_map_lookup_elem(&sensitive_dirs, nk) != NULL;
}

static __always_inline int is_ipv4_allowed(__u32 ip_be) {
    struct lpm_ipv4_key key = {
        .prefixlen = 32,
        .addr = ip_be,
    };
    return bpf_map_lookup_elem(&allowed_egress_lpm, &key) != NULL;
}

static __always_inline int is_ipv4_blocked(__u32 ip_be) {
    struct lpm_ipv4_key key = {
        .prefixlen = 32,
        .addr = ip_be,
    };
    return bpf_map_lookup_elem(&blocked_egress_lpm, &key) != NULL;
}

// Check whether path begins with "/tmp/", "/dev/shm/", or "memfd:"
static __always_inline int is_suspicious_exec_path(const char *p) {
    // "/tmp/"
    if (p[0] == '/' && p[1] == 't' && p[2] == 'm' && p[3] == 'p' && p[4] == '/')
        return 1;
    // "/dev/shm/"
    if (p[0] == '/' && p[1] == 'd' && p[2] == 'e' && p[3] == 'v' && p[4] == '/' &&
        p[5] == 's' && p[6] == 'h' && p[7] == 'm' && p[8] == '/')
        return 1;
    // "memfd:"
    if (p[0] == 'm' && p[1] == 'e' && p[2] == 'm' && p[3] == 'f' && p[4] == 'd' && p[5] == ':')
        return 1;
    // "/proc/self/fd/"
    if (p[0] == '/' && p[1] == 'p' && p[2] == 'r' && p[3] == 'o' && p[4] == 'c' && p[5] == '/' &&
        p[6] == 's' && p[7] == 'e' && p[8] == 'l' && p[9] == 'f' && p[10] == '/' &&
        p[11] == 'f' && p[12] == 'd' && p[13] == '/')
        return 1;
    return 0;
}

// ============================================================================
// Process Lifecycle: Lineage Propagation & Cleanup
// ============================================================================

SEC("tracepoint/sched/sched_process_fork")
int tp_sched_process_fork(struct trace_event_raw_sched_process_fork *ctx) {
    __u32 parent_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 child_pid = (__u32)BPF_CORE_READ(ctx, child_pid);

    if (child_pid == 0 || child_pid == parent_tgid)
        return 0;

    struct agent_state *parent_st = bpf_map_lookup_elem(&tracked_agents, &parent_tgid);
    if (!parent_st)
        return 0;

    struct agent_state child_st = {};
    child_st.root_agent_pid = parent_st->root_agent_pid;
    child_st.taint_flags = parent_st->taint_flags | TAINT_TRACKED_AGENT;
    child_st.secret_access_cnt = parent_st->secret_access_cnt;
    child_st.exec_cnt = 0;
    child_st.first_seen_ns = bpf_ktime_get_ns();
    child_st.last_secret_ns = parent_st->last_secret_ns;

    bpf_map_update_elem(&tracked_agents, &child_pid, &child_st, BPF_ANY);

    // Propagate active quarantine to newly forked children so rogue agents cannot fork-bomb escape
    if (bpf_map_lookup_elem(&blocked_pids, &parent_tgid) != NULL) {
        __u32 reason = 1;
        bpf_map_update_elem(&blocked_pids, &child_pid, &reason, BPF_ANY);
    }

    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int tp_sched_process_exit(struct trace_event_raw_sched_process_exit *ctx) {
    (void)ctx;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u32 tid = (__u32)pid_tgid;

    // Only clean up when the thread group leader exits
    if (pid == tid) {
        bpf_map_delete_elem(&tracked_agents, &pid);
        bpf_map_delete_elem(&blocked_pids, &pid);
    }
    return 0;
}

// ============================================================================
// BPF LSM Hooks (Synchronous In-Kernel Blocking: returns -EPERM before action)
// ============================================================================

SEC("lsm/file_open")
int BPF_PROG(lsm_file_open, struct file *file) {
    struct shield_config *cfg = get_config();
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);

    if (is_self_process(pid, cfg))
        return 0;

    // Immediately deny quarantined rogue PIDs
    if (bpf_map_lookup_elem(&blocked_pids, &pid) != NULL) {
        if (cfg && cfg->mode != MODE_AUDIT)
            return -EPERM;
    }

    if (is_trusted_comm())
        return 0;

    __u32 zero = 0;
    struct name_key *nk = bpf_map_lookup_elem(&scratch_name, &zero);
    if (!nk)
        return 0;

    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    if (!dentry)
        return 0;

    int matched = 0;

    // 1. Check exact resolved filename (immune to symlinks and ../ traversal)
    __builtin_memset(nk, 0, sizeof(*nk));
    const unsigned char *fname_ptr = BPF_CORE_READ(dentry, d_name.name);
    if (fname_ptr) {
        bpf_probe_read_kernel_str(nk->name, sizeof(nk->name), fname_ptr);
        if (is_sensitive_name(nk))
            matched = 1;
    }

    // 2. Walk up 3 parent directories to detect access inside .ssh, .aws, .kube, .gnupg, etc.
    struct dentry *p1 = BPF_CORE_READ(dentry, d_parent);
    struct dentry *p2 = NULL;
    struct dentry *p3 = NULL;

    if (p1 && p1 != dentry) {
        if (!matched) {
            __builtin_memset(nk, 0, sizeof(*nk));
            const unsigned char *p1_ptr = BPF_CORE_READ(p1, d_name.name);
            if (p1_ptr) {
                bpf_probe_read_kernel_str(nk->name, sizeof(nk->name), p1_ptr);
                if (is_sensitive_dir(nk))
                    matched = 2;
            }
        }
        p2 = BPF_CORE_READ(p1, d_parent);
        if (p2 && p2 != p1) {
            if (!matched) {
                __builtin_memset(nk, 0, sizeof(*nk));
                const unsigned char *p2_ptr = BPF_CORE_READ(p2, d_name.name);
                if (p2_ptr) {
                    bpf_probe_read_kernel_str(nk->name, sizeof(nk->name), p2_ptr);
                    if (is_sensitive_dir(nk))
                        matched = 3;
                }
            }
            p3 = BPF_CORE_READ(p2, d_parent);
            if (p3 && p3 != p2 && !matched) {
                __builtin_memset(nk, 0, sizeof(*nk));
                const unsigned char *p3_ptr = BPF_CORE_READ(p3, d_name.name);
                if (p3_ptr) {
                    bpf_probe_read_kernel_str(nk->name, sizeof(nk->name), p3_ptr);
                    if (is_sensitive_dir(nk))
                        matched = 4;
                }
            }
        }
    }

    if (!matched)
        return 0;

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);
    int is_tracked = (st != NULL && (st->taint_flags & TAINT_TRACKED_AGENT));
    __u32 root_pid = st ? st->root_agent_pid : 0;

    // Taint the process & its AI agent root for downstream exfiltration correlation
    taint_agent_tree(pid, st, TAINT_READ_SECRET);

    __u32 action = ACTION_AUDIT;
    __u32 severity = is_tracked ? SEV_CRITICAL : SEV_HIGH;
    int ret = 0;

    if (cfg && cfg->mode != MODE_AUDIT) {
        if (is_tracked) {
            action = ACTION_BLOCKED;
            ret = -EPERM;
            if (cfg->mode == MODE_KILL) {
                bpf_send_signal(SIGKILL);
                action = ACTION_KILLED;
            }
        } else {
            action = ACTION_ALERT;
        }
    }

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, EVENT_SECRET_OPEN, action, severity,
                          st ? st->taint_flags : TAINT_READ_SECRET, root_pid);
        ev->aux_u64 = (__u64)matched;

        if (fname_ptr)
            bpf_probe_read_kernel_str(ev->filename, sizeof(ev->filename), fname_ptr);
        if (p1 && p1 != dentry) {
            const unsigned char *p1_name = BPF_CORE_READ(p1, d_name.name);
            if (p1_name)
                bpf_probe_read_kernel_str(ev->parent_dir, sizeof(ev->parent_dir), p1_name);
        }
        if (p2 && p2 != p1) {
            const unsigned char *p2_name = BPF_CORE_READ(p2, d_name.name);
            if (p2_name)
                bpf_probe_read_kernel_str(ev->ancestor_dir, sizeof(ev->ancestor_dir), p2_name);
        }

        bpf_ringbuf_submit(ev, 0);
    }

    return ret;
}

SEC("lsm/socket_connect")
int BPF_PROG(lsm_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen) {
    (void)sock;
    (void)addrlen;

    struct shield_config *cfg = get_config();
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);

    if (is_self_process(pid, cfg) || !address)
        return 0;

    __u16 family = BPF_CORE_READ(address, sa_family);
    if (family != AF_INET)
        return 0;

    struct sockaddr_in *addr_in = (struct sockaddr_in *)address;
    __u32 dst_ip = BPF_CORE_READ(addr_in, sin_addr.s_addr);
    __u16 dst_port = bpf_ntohs(BPF_CORE_READ(addr_in, sin_port));

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);
    int is_quarantined = (bpf_map_lookup_elem(&blocked_pids, &pid) != NULL);
    int is_tainted = (st != NULL && (st->taint_flags & TAINT_READ_SECRET));
    int is_tracked = (st != NULL && (st->taint_flags & TAINT_TRACKED_AGENT));
    int blocked_ip = is_ipv4_blocked(dst_ip);
    int allowed_ip = is_ipv4_allowed(dst_ip);
    int susp_port = (bpf_map_lookup_elem(&suspicious_ports, &dst_port) != NULL);

    // Fast path: skip benign connections from untracked, untainted processes to normal destinations
    if (!is_quarantined && !is_tracked && !is_tainted && !blocked_ip && !susp_port)
        return 0;

    // Allowlisted internal/local egress for non-quarantined, non-suspicious ports
    if (allowed_ip && !blocked_ip && !is_quarantined && !susp_port)
        return 0;

    __u32 event_type = EVENT_NET_CONNECT;
    __u32 action = ACTION_AUDIT;
    __u32 severity = SEV_MEDIUM;
    int should_block = 0;

    if (is_quarantined) {
        event_type = EVENT_EXFIL_BLOCKED;
        severity = SEV_CRITICAL;
        should_block = 1;
    } else if (blocked_ip && cfg && cfg->block_imds) {
        event_type = EVENT_EXFIL_BLOCKED;
        severity = SEV_CRITICAL;
        should_block = 1;
    } else if (is_tainted && !allowed_ip && cfg && cfg->block_tainted_egress) {
        event_type = EVENT_EXFIL_BLOCKED;
        severity = SEV_CRITICAL;
        should_block = 1;
        taint_agent_tree(pid, st, TAINT_EXFIL_ATTEMPT);
    } else if (susp_port) {
        event_type = EVENT_EXFIL_BLOCKED;
        severity = SEV_HIGH;
        if (is_tracked)
            should_block = 1;
    }

    int ret = 0;
    if (should_block && cfg && cfg->mode != MODE_AUDIT) {
        action = ACTION_BLOCKED;
        ret = -EPERM;
        if (cfg->mode == MODE_KILL) {
            bpf_send_signal(SIGKILL);
            action = ACTION_KILLED;
        }
    } else if (should_block) {
        action = ACTION_ALERT;
    }

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, event_type, action, severity,
                          st ? st->taint_flags : TAINT_NONE,
                          st ? st->root_agent_pid : 0);
        ev->dst_ip = dst_ip;
        ev->dst_port = dst_port;
        ev->aux_u16 = family;
        bpf_ringbuf_submit(ev, 0);
    }

    return ret;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(lsm_bprm_check_security, struct linux_binprm *bprm) {
    struct shield_config *cfg = get_config();
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);

    if (is_self_process(pid, cfg) || !bprm)
        return 0;

    if (bpf_map_lookup_elem(&blocked_pids, &pid) != NULL) {
        if (cfg && cfg->mode != MODE_AUDIT)
            return -EPERM;
    }

    __u32 zero = 0;
    struct path_buf *pb = bpf_map_lookup_elem(&scratch_path, &zero);
    if (!pb)
        return 0;

    __builtin_memset(pb, 0, sizeof(*pb));
    const char *fname = BPF_CORE_READ(bprm, filename);
    if (fname)
        bpf_probe_read_kernel_str(pb->buf, sizeof(pb->buf), fname);

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);
    int susp_path = is_suspicious_exec_path(pb->buf);

    if (st)
        st->exec_cnt++;

    // Only emit events for tracked agents, tainted processes, or suspicious execution paths
    if (!st && !susp_path)
        return 0;

    __u32 action = ACTION_AUDIT;
    __u32 severity = susp_path ? SEV_CRITICAL : SEV_INFO;
    int ret = 0;

    if (susp_path) {
        taint_agent_tree(pid, st, TAINT_SUSPICIOUS_EXEC);
        if (cfg && cfg->block_fileless_exec && cfg->mode != MODE_AUDIT) {
            action = ACTION_BLOCKED;
            ret = -EPERM;
            if (cfg->mode == MODE_KILL) {
                bpf_send_signal(SIGKILL);
                action = ACTION_KILLED;
            }
        } else {
            action = ACTION_ALERT;
        }
    }

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, EVENT_EXEC, action, severity,
                          st ? st->taint_flags : TAINT_NONE,
                          st ? st->root_agent_pid : 0);
        if (fname)
            bpf_probe_read_kernel_str(ev->path, sizeof(ev->path), fname);
        bpf_ringbuf_submit(ev, 0);
    }

    return ret;
}

// ============================================================================
// Tracepoint Fallback & Active Exploit Detection Hooks
// ============================================================================

// Fallback openat monitor when BPF LSM is unavailable on the host kernel
SEC("tracepoint/syscalls/sys_enter_openat")
int tp_sys_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    struct shield_config *cfg = get_config();
    if (cfg && cfg->lsm_active)
        return 0; // Handled synchronously by lsm/file_open

    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_self_process(pid, cfg) || is_trusted_comm())
        return 0;

    __u32 zero = 0;
    struct path_buf *pb = bpf_map_lookup_elem(&scratch_path, &zero);
    struct name_key *nk = bpf_map_lookup_elem(&scratch_name, &zero);
    if (!pb || !nk)
        return 0;

    __builtin_memset(pb, 0, sizeof(*pb));
    long n = bpf_probe_read_user_str(pb->buf, sizeof(pb->buf), (const void *)ctx->args[1]);
    if (n <= 1)
        return 0;

    __u32 last_slash = 0;
    __u32 prev_slash = 0;
    __u32 slash_cnt = 0;

    for (int i = 0; i < MAX_PATH_LEN; i++) {
        char c = pb->buf[i];
        if (c == '\0')
            break;
        if (c == '/') {
            prev_slash = last_slash;
            last_slash = (__u32)i;
            slash_cnt++;
        }
    }

    // Extract basename into nk->name and check sensitive_files
    __u32 base_off = slash_cnt > 0 ? (last_slash + 1) : 0;
    __builtin_memset(nk, 0, sizeof(*nk));
    for (int j = 0; j < MAX_NAME_LEN - 1; j++) {
        __u32 pos = base_off + (__u32)j;
        if (pos >= MAX_PATH_LEN)
            break;
        char c = pb->buf[pos & (MAX_PATH_LEN - 1)];
        if (c == '\0')
            break;
        nk->name[j] = c;
    }

    int matched = is_sensitive_name(nk) ? 1 : 0;

    // Extract parent dir component if present and check sensitive_dirs
    if (!matched && slash_cnt >= 2) {
        __u32 par_off = prev_slash + 1;
        __builtin_memset(nk, 0, sizeof(*nk));
        for (int j = 0; j < MAX_NAME_LEN - 1; j++) {
            __u32 pos = par_off + (__u32)j;
            if (pos >= last_slash || pos >= MAX_PATH_LEN)
                break;
            char c = pb->buf[pos & (MAX_PATH_LEN - 1)];
            if (c == '\0' || c == '/')
                break;
            nk->name[j] = c;
        }
        if (is_sensitive_dir(nk))
            matched = 2;
    }

    if (!matched)
        return 0;

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);
    int is_tracked = (st != NULL && (st->taint_flags & TAINT_TRACKED_AGENT));
    taint_agent_tree(pid, st, TAINT_READ_SECRET);

    __u32 action = ACTION_ALERT;
    __u32 severity = is_tracked ? SEV_CRITICAL : SEV_HIGH;
    if (cfg && cfg->mode != MODE_AUDIT && is_tracked) {
        bpf_send_signal(SIGKILL);
        action = ACTION_KILLED;
    }

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, EVENT_SECRET_OPEN, action, severity,
                          st ? st->taint_flags : TAINT_READ_SECRET,
                          st ? st->root_agent_pid : 0);
        bpf_probe_read_user_str(ev->path, sizeof(ev->path), (const void *)ctx->args[1]);
        bpf_ringbuf_submit(ev, 0);
    }

    return 0;
}

// Fallback connect monitor when BPF LSM is unavailable
SEC("tracepoint/syscalls/sys_enter_connect")
int tp_sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    struct shield_config *cfg = get_config();
    if (cfg && cfg->lsm_active)
        return 0;

    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_self_process(pid, cfg))
        return 0;

    struct sockaddr_in addr_in = {};
    if (bpf_probe_read_user(&addr_in, sizeof(addr_in), (const void *)ctx->args[1]) != 0)
        return 0;

    if (addr_in.sin_family != AF_INET)
        return 0;

    __u32 dst_ip = addr_in.sin_addr.s_addr;
    __u16 dst_port = bpf_ntohs(addr_in.sin_port);

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);
    int is_tainted = (st != NULL && (st->taint_flags & TAINT_READ_SECRET));
    int is_tracked = (st != NULL && (st->taint_flags & TAINT_TRACKED_AGENT));
    int blocked_ip = is_ipv4_blocked(dst_ip);
    int allowed_ip = is_ipv4_allowed(dst_ip);
    int susp_port = (bpf_map_lookup_elem(&suspicious_ports, &dst_port) != NULL);

    if (!is_tracked && !is_tainted && !blocked_ip && !susp_port)
        return 0;
    if (allowed_ip && !blocked_ip && !susp_port)
        return 0;

    __u32 event_type = EVENT_NET_CONNECT;
    __u32 action = ACTION_AUDIT;
    __u32 severity = SEV_MEDIUM;
    int kill_it = 0;

    if (blocked_ip && cfg && cfg->block_imds) {
        event_type = EVENT_EXFIL_BLOCKED;
        severity = SEV_CRITICAL;
        kill_it = 1;
    } else if (is_tainted && !allowed_ip && cfg && cfg->block_tainted_egress) {
        event_type = EVENT_EXFIL_BLOCKED;
        severity = SEV_CRITICAL;
        kill_it = 1;
    } else if (susp_port && is_tracked) {
        event_type = EVENT_EXFIL_BLOCKED;
        severity = SEV_HIGH;
        kill_it = 1;
    }

    if (kill_it && cfg && cfg->mode != MODE_AUDIT) {
        bpf_send_signal(SIGKILL);
        action = ACTION_KILLED;
    } else if (kill_it) {
        action = ACTION_ALERT;
    }

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, event_type, action, severity,
                          st ? st->taint_flags : TAINT_NONE,
                          st ? st->root_agent_pid : 0);
        ev->dst_ip = dst_ip;
        ev->dst_port = dst_port;
        ev->aux_u16 = AF_INET;
        bpf_ringbuf_submit(ev, 0);
    }

    return 0;
}

// Fallback execve monitor when BPF LSM is unavailable
SEC("tracepoint/syscalls/sys_enter_execve")
int tp_sys_enter_execve(struct trace_event_raw_sys_enter *ctx) {
    struct shield_config *cfg = get_config();
    if (cfg && cfg->lsm_active)
        return 0;

    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_self_process(pid, cfg))
        return 0;

    __u32 zero = 0;
    struct path_buf *pb = bpf_map_lookup_elem(&scratch_path, &zero);
    if (!pb)
        return 0;

    __builtin_memset(pb, 0, sizeof(*pb));
    bpf_probe_read_user_str(pb->buf, sizeof(pb->buf), (const void *)ctx->args[0]);

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);
    int susp_path = is_suspicious_exec_path(pb->buf);

    if (!st && !susp_path)
        return 0;

    __u32 action = ACTION_AUDIT;
    __u32 severity = susp_path ? SEV_CRITICAL : SEV_INFO;
    if (susp_path && cfg && cfg->block_fileless_exec && cfg->mode != MODE_AUDIT) {
        bpf_send_signal(SIGKILL);
        action = ACTION_KILLED;
    }

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, EVENT_EXEC, action, severity,
                          st ? st->taint_flags : TAINT_NONE,
                          st ? st->root_agent_pid : 0);
        bpf_probe_read_user_str(ev->path, sizeof(ev->path), (const void *)ctx->args[0]);
        bpf_ringbuf_submit(ev, 0);
    }

    return 0;
}

// Detect fileless malware staging via memfd_create()
SEC("tracepoint/syscalls/sys_enter_memfd_create")
int tp_sys_enter_memfd_create(struct trace_event_raw_sys_enter *ctx) {
    struct shield_config *cfg = get_config();
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_self_process(pid, cfg) || is_trusted_comm())
        return 0;

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);

    // Always report memfd_create from tracked agents or non-root processes
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    if (!st && uid == 0)
        return 0;

    taint_agent_tree(pid, st, TAINT_SUSPICIOUS_EXEC);

    __u32 action = ACTION_ALERT;
    if (st && cfg && cfg->block_fileless_exec && cfg->mode == MODE_KILL) {
        bpf_send_signal(SIGKILL);
        action = ACTION_KILLED;
    }

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, EVENT_FILELESS_MEMFD, action, SEV_HIGH,
                          st ? st->taint_flags : TAINT_SUSPICIOUS_EXEC,
                          st ? st->root_agent_pid : 0);
        ev->aux_u64 = (__u64)ctx->args[1];
        bpf_probe_read_user_str(ev->parent_dir, sizeof(ev->parent_dir), (const void *)ctx->args[0]);
        bpf_ringbuf_submit(ev, 0);
    }

    return 0;
}

// Detect process injection & memory credential dumping via ptrace()
SEC("tracepoint/syscalls/sys_enter_ptrace")
int tp_sys_enter_ptrace(struct trace_event_raw_sys_enter *ctx) {
    struct shield_config *cfg = get_config();
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_self_process(pid, cfg) || is_trusted_comm())
        return 0;

    long req = (long)ctx->args[0];
    if (req != PTRACE_ATTACH && req != PTRACE_SEIZE &&
        req != PTRACE_POKETEXT && req != PTRACE_POKEDATA &&
        req != PTRACE_PEEKTEXT && req != PTRACE_PEEKDATA &&
        req != PTRACE_SETREGS) {
        return 0;
    }

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);
    __u32 action = ACTION_ALERT;

    if (cfg && cfg->block_ptrace && cfg->mode != MODE_AUDIT) {
        if (st || req == PTRACE_POKETEXT || req == PTRACE_POKEDATA || req == PTRACE_SETREGS) {
            bpf_send_signal(SIGKILL);
            action = ACTION_KILLED;
        }
    }

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, EVENT_PTRACE_INJECT, action, SEV_CRITICAL,
                          st ? st->taint_flags : TAINT_NONE,
                          st ? st->root_agent_pid : 0);
        ev->aux_u16 = (__u16)req;
        ev->aux_u64 = (__u64)ctx->args[1]; // target PID
        bpf_ringbuf_submit(ev, 0);
    }

    return 0;
}

// Detect unauthorized kernel module loading (rootkit installation)
SEC("tracepoint/syscalls/sys_enter_init_module")
int tp_sys_enter_init_module(struct trace_event_raw_sys_enter *ctx) {
    struct shield_config *cfg = get_config();
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_self_process(pid, cfg) || is_trusted_comm())
        return 0;

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);
    __u32 action = ACTION_ALERT;

    if (cfg && cfg->block_kmodule && cfg->mode != MODE_AUDIT) {
        bpf_send_signal(SIGKILL);
        action = ACTION_KILLED;
    }

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, EVENT_KMODULE_LOAD, action, SEV_CRITICAL,
                          st ? st->taint_flags : TAINT_NONE,
                          st ? st->root_agent_pid : 0);
        ev->aux_u64 = (__u64)ctx->args[1]; // module image len
        bpf_ringbuf_submit(ev, 0);
    }

    return 0;
}

SEC("tracepoint/syscalls/sys_enter_finit_module")
int tp_sys_enter_finit_module(struct trace_event_raw_sys_enter *ctx) {
    struct shield_config *cfg = get_config();
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_self_process(pid, cfg) || is_trusted_comm())
        return 0;

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);
    __u32 action = ACTION_ALERT;

    if (cfg && cfg->block_kmodule && cfg->mode != MODE_AUDIT) {
        bpf_send_signal(SIGKILL);
        action = ACTION_KILLED;
    }

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, EVENT_KMODULE_LOAD, action, SEV_CRITICAL,
                          st ? st->taint_flags : TAINT_NONE,
                          st ? st->root_agent_pid : 0);
        ev->aux_u64 = (__u64)ctx->args[0]; // fd
        bpf_ringbuf_submit(ev, 0);
    }

    return 0;
}

// Detect unexpected privilege escalation attempts (setuid(0) by non-root / tracked agents)
SEC("tracepoint/syscalls/sys_enter_setuid")
int tp_sys_enter_setuid(struct trace_event_raw_sys_enter *ctx) {
    struct shield_config *cfg = get_config();
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_self_process(pid, cfg) || is_trusted_comm())
        return 0;

    __u32 target_uid = (__u32)ctx->args[0];
    __u32 cur_uid = (__u32)bpf_get_current_uid_gid();
    if (target_uid != 0 || cur_uid == 0)
        return 0;

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);
    __u32 action = ACTION_ALERT;

    if (st && cfg && cfg->mode == MODE_KILL) {
        bpf_send_signal(SIGKILL);
        action = ACTION_KILLED;
    }

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, EVENT_PRIV_ESCALATION, action, SEV_CRITICAL,
                          st ? st->taint_flags : TAINT_NONE,
                          st ? st->root_agent_pid : 0);
        ev->aux_u64 = (__u64)target_uid;
        bpf_ringbuf_submit(ev, 0);
    }

    return 0;
}

// Detect container escape / namespace manipulation via unshare()
SEC("tracepoint/syscalls/sys_enter_unshare")
int tp_sys_enter_unshare(struct trace_event_raw_sys_enter *ctx) {
    struct shield_config *cfg = get_config();
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_self_process(pid, cfg) || is_trusted_comm())
        return 0;

    __u32 ppid = get_ppid();
    struct agent_state *st = get_or_track_agent(pid, ppid, cfg);
    if (!st)
        return 0;

    struct shield_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        fill_common_event(ev, EVENT_NS_ESCAPE, ACTION_ALERT, SEV_HIGH,
                          st->taint_flags, st->root_agent_pid);
        ev->aux_u64 = (__u64)ctx->args[0]; // unshare_flags
        bpf_ringbuf_submit(ev, 0);
    }

    return 0;
}
