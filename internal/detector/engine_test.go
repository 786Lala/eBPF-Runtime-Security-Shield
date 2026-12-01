package detector

import (
	"testing"
	"time"

	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/config"
	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/ebpf"
	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/monitor"
)

type mockController struct {
	quarantined []uint32
	tracked     []uint32
}

func (m *mockController) QuarantinePID(pid uint32) error {
	m.quarantined = append(m.quarantined, pid)
	return nil
}

func (m *mockController) TrackAgentPID(pid uint32) error {
	m.tracked = append(m.tracked, pid)
	return nil
}

func (m *mockController) LSMActive() bool { return true }

func newTestEngine(t *testing.T, mode string) (*Engine, *mockController, *[]uint32) {
	t.Helper()
	pol := config.DefaultPolicy()
	pol.Mode = mode
	ctrl := &mockController{}
	var killed []uint32

	eng := NewEngine(pol, ctrl)
	eng.killer = func(pid uint32) error {
		killed = append(killed, pid)
		return nil
	}
	eng.inspectFn = func(pid uint32) monitor.ProcessInfo {
		return monitor.ProcessInfo{
			PID:     pid,
			Comm:    "python3",
			Cmdline: "python3 rogue_agent.py --mcp",
		}
	}
	return eng, ctrl, &killed
}

func TestReadThenExfilCorrelationAndQuarantine(t *testing.T) {
	eng, ctrl, killed := newTestEngine(t, "kill")
	baseTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	eng.nowFn = func() time.Time { return baseTime }

	// Step 1: AI agent reads ~/.ssh/id_rsa
	f1 := eng.Evaluate(ebpf.Event{
		PID:          5001,
		PPID:         5000,
		RootAgentPID: 5000,
		EventType:    ebpf.EventSecretOpen,
		Action:       ebpf.ActionBlocked,
		Severity:     ebpf.SevCritical,
		Flags:        ebpf.TaintTrackedAgent | ebpf.TaintReadSecret,
		Comm:         "cat",
		TargetPath:   "/home/dev/.ssh/id_rsa",
	})
	if f1 == nil || f1.Category != "SECRET_THEFT" {
		t.Fatalf("expected SECRET_THEFT finding, got %+v", f1)
	}

	// Step 2: 3 seconds later, sibling process tries to connect to external IP
	eng.nowFn = func() time.Time { return baseTime.Add(3 * time.Second) }
	f2 := eng.Evaluate(ebpf.Event{
		PID:          5002,
		PPID:         5000,
		RootAgentPID: 5000,
		EventType:    ebpf.EventNetConnect,
		Action:       ebpf.ActionAlert,
		Severity:     ebpf.SevHigh,
		Flags:        ebpf.TaintTrackedAgent,
		Comm:         "curl",
		DstIP:        "198.51.100.77",
		DstPort:      443,
	})
	if f2 == nil {
		t.Fatal("expected correlated DATA_EXFILTRATION finding, got nil")
	}
	if f2.RuleID != "AEGIS-EXFIL-002" || f2.Severity != "CRITICAL" {
		t.Fatalf("unexpected exfil finding: %+v", f2)
	}
	if len(ctrl.quarantined) < 2 {
		t.Fatalf("expected both child and root PIDs to be quarantined in BPF map, got %v", ctrl.quarantined)
	}
	if len(*killed) != 1 || (*killed)[0] != 5002 {
		t.Fatalf("expected PID 5002 to be killed in kill mode, got %v", *killed)
	}
}

func TestActiveExploitDetections(t *testing.T) {
	eng, _, _ := newTestEngine(t, "enforce")

	cases := []struct {
		name     string
		ev       ebpf.Event
		wantRule string
	}{
		{
			name: "fileless memfd",
			ev: ebpf.Event{
				PID:       6100,
				EventType: ebpf.EventFilelessMemfd,
				Action:    ebpf.ActionAlert,
				Severity:  ebpf.SevHigh,
				Comm:      "python3",
				ParentDir: "payload_stage2",
			},
			wantRule: "AEGIS-EXPLOIT-MEMFD",
		},
		{
			name: "ptrace injection",
			ev: ebpf.Event{
				PID:       6101,
				EventType: ebpf.EventPtraceInject,
				Action:    ebpf.ActionKilled,
				Severity:  ebpf.SevCritical,
				Comm:      "evil_bin",
				AuxU16:    16,
				AuxU64:    1234,
			},
			wantRule: "AEGIS-EXPLOIT-PTRACE",
		},
		{
			name: "kernel module rootkit",
			ev: ebpf.Event{
				PID:       6102,
				EventType: ebpf.EventKModuleLoad,
				Action:    ebpf.ActionKilled,
				Severity:  ebpf.SevCritical,
				Comm:      "insmod",
			},
			wantRule: "AEGIS-EXPLOIT-ROOTKIT",
		},
		{
			name: "cloud IMDS SSRF",
			ev: ebpf.Event{
				PID:       6103,
				EventType: ebpf.EventExfilBlocked,
				Action:    ebpf.ActionBlocked,
				Severity:  ebpf.SevCritical,
				Comm:      "node",
				DstIP:     "169.254.169.254",
				DstPort:   80,
			},
			wantRule: "AEGIS-SSRF-IMDS",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := eng.Evaluate(tc.ev)
			if f == nil {
				t.Fatalf("expected finding for %s, got nil", tc.name)
			}
			if f.RuleID != tc.wantRule {
				t.Fatalf("got rule %q, want %q", f.RuleID, tc.wantRule)
			}
		})
	}
}

func TestSecretReconBurstDetection(t *testing.T) {
	eng, _, _ := newTestEngine(t, "audit")
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	eng.nowFn = func() time.Time { return now }

	files := []string{"/home/dev/.env", "/home/dev/.aws/credentials", "/home/dev/.ssh/id_rsa"}
	var last *Finding
	for _, path := range files {
		last = eng.Evaluate(ebpf.Event{
			PID:          7001,
			RootAgentPID: 7001,
			EventType:    ebpf.EventSecretOpen,
			Action:       ebpf.ActionAudit,
			Severity:     ebpf.SevCritical,
			Flags:        ebpf.TaintTrackedAgent,
			Comm:         "python3",
			TargetPath:   path,
		})
	}
	if last == nil || last.RuleID != "AEGIS-RECON-002" {
		t.Fatalf("expected recon burst rule AEGIS-RECON-002, got %+v", last)
	}
}
