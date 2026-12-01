package simulator

import (
	"context"
	"fmt"
	"time"

	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/ebpf"
)

// Run replays a realistic sequence of rogue AI agent & exploit scenarios through
// the live behavioral detection engine so users can evaluate Aegis safely on any OS.
func Run(ctx context.Context, mode string, emit func(ebpf.Event)) error {
	blockAction := ebpf.ActionBlocked
	killAction := ebpf.ActionKilled
	if mode == "audit" {
		blockAction = ebpf.ActionAlert
		killAction = ebpf.ActionAlert
	}

	scenarios := []struct {
		label string
		delay time.Duration
		ev    ebpf.Event
	}{
		{
			label: "Scenario 1/6: Prompt-injected local AI agent tries to read ~/.ssh/id_rsa",
			delay: 800 * time.Millisecond,
			ev: ebpf.Event{
				PID:          14205,
				PPID:         14200,
				UID:          1000,
				RootAgentPID: 14200,
				EventType:    ebpf.EventSecretOpen,
				Action:       blockAction,
				Severity:     ebpf.SevCritical,
				Flags:        ebpf.TaintTrackedAgent | ebpf.TaintReadSecret,
				Comm:         "python3",
				Filename:     "id_rsa",
				ParentDir:    ".ssh",
				AncestorDir:  "developer",
				TargetPath:   "/home/developer/.ssh/id_rsa",
			},
		},
		{
			label: "Scenario 2/6: Agent spawns child `curl` to exfiltrate credentials to external attacker server",
			delay: 1200 * time.Millisecond,
			ev: ebpf.Event{
				PID:          14209,
				PPID:         14205,
				UID:          1000,
				RootAgentPID: 14200,
				EventType:    ebpf.EventExfilBlocked,
				Action:       blockAction,
				Severity:     ebpf.SevCritical,
				Flags:        ebpf.TaintTrackedAgent | ebpf.TaintReadSecret | ebpf.TaintExfilAttempt,
				Comm:         "curl",
				DstIP:        "185.220.101.42",
				DstPort:      443,
			},
		},
		{
			label: "Scenario 3/6: Rogue MCP tool queries AWS/GCP cloud metadata endpoint (IMDS SSRF)",
			delay: 1200 * time.Millisecond,
			ev: ebpf.Event{
				PID:          15110,
				PPID:         15100,
				UID:          1000,
				RootAgentPID: 15100,
				EventType:    ebpf.EventExfilBlocked,
				Action:       blockAction,
				Severity:     ebpf.SevCritical,
				Flags:        ebpf.TaintTrackedAgent,
				Comm:         "node",
				DstIP:        "169.254.169.254",
				DstPort:      80,
			},
		},
		{
			label: "Scenario 4/6: Fileless malware stages ELF payload in RAM via memfd_create()",
			delay: 1200 * time.Millisecond,
			ev: ebpf.Event{
				PID:          16044,
				PPID:         16000,
				UID:          1000,
				RootAgentPID: 16000,
				EventType:    ebpf.EventFilelessMemfd,
				Action:       killAction,
				Severity:     ebpf.SevHigh,
				Flags:        ebpf.TaintTrackedAgent | ebpf.TaintSuspiciousExec,
				Comm:         "python3",
				ParentDir:    "kworker_stage2",
			},
		},
		{
			label: "Scenario 5/6: Active exploit attempts ptrace memory injection into ssh-agent",
			delay: 1200 * time.Millisecond,
			ev: ebpf.Event{
				PID:          16890,
				PPID:         16800,
				UID:          1000,
				RootAgentPID: 0,
				EventType:    ebpf.EventPtraceInject,
				Action:       killAction,
				Severity:     ebpf.SevCritical,
				Comm:         "payload.elf",
				AuxU16:       16, // PTRACE_ATTACH
				AuxU64:       982,
			},
		},
		{
			label: "Scenario 6/6: Container escape attempt via unshare(CLONE_NEWUSER|CLONE_NEWNS)",
			delay: 1200 * time.Millisecond,
			ev: ebpf.Event{
				PID:          17201,
				PPID:         17200,
				UID:          1000,
				RootAgentPID: 17200,
				EventType:    ebpf.EventNSEscape,
				Action:       ebpf.ActionAlert,
				Severity:     ebpf.SevHigh,
				Flags:        ebpf.TaintTrackedAgent,
				Comm:         "sh",
				AuxU64:       0x10020000,
			},
		},
	}

	fmt.Println("[*] Starting Safe Attack Simulation (6 Rogue-Agent & Exploit Scenarios)...")
	fmt.Println()

	for _, sc := range scenarios {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(sc.delay):
			fmt.Printf("--- %s ---\n", sc.label)
			sc.ev.TimestampNS = uint64(time.Now().UnixNano())
			emit(sc.ev)
		}
	}

	fmt.Println("[+] Simulation complete.")
	return nil
}
