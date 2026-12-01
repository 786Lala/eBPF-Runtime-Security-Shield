package detector

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/config"
	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/ebpf"
	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/monitor"
)

// Finding is an enriched, risk-scored security alert produced by the behavioral engine.
type Finding struct {
	Timestamp   time.Time           `json:"timestamp"`
	RuleID      string              `json:"rule_id"`
	Category    string              `json:"category"`
	Severity    string              `json:"severity"`
	Action      string              `json:"action"`
	RiskScore   int                 `json:"risk_score"`
	Summary     string              `json:"summary"`
	Indicators  []string            `json:"indicators,omitempty"`
	Event       ebpf.Event          `json:"event"`
	ProcessInfo monitor.ProcessInfo `json:"process_info"`
}

// treeState tracks rolling behavioral telemetry for a process or AI agent tree.
type treeState struct {
	RootPID        uint32
	RiskScore      int
	SecretOpens    []time.Time
	Execs          []time.Time
	LastSecretTime time.Time
	LastSecretPath string
	Quarantined    bool
	ConfirmedAgent bool
}

// ProcessKiller abstracts process termination so unit tests can mock SIGKILL cleanly.
type ProcessKiller func(pid uint32) error

// Engine evaluates kernel events in real time for rogue AI agent behavior,
// anomalous syscall bursts, data exfiltration chains, and active exploits.
type Engine struct {
	mu            sync.Mutex
	policy        *config.Policy
	ctrl          ebpf.Controller
	killer        ProcessKiller
	trees         map[uint32]*treeState
	suspBins      map[string]bool
	agentMarkers  []string
	nowFn         func() time.Time
	inspectFn     func(uint32) monitor.ProcessInfo
	totalEvents   uint64
	totalAlerts   uint64
	totalBlocked  uint64
	totalKilled   uint64
}

// Stats holds real-time counters for CLI reporting and Prometheus metrics.
type Stats struct {
	TotalEvents   uint64 `json:"total_events"`
	TotalAlerts   uint64 `json:"total_alerts"`
	TotalBlocked  uint64 `json:"total_blocked"`
	TotalKilled   uint64 `json:"total_killed"`
	TrackedTrees  int    `json:"tracked_trees"`
}

// NewEngine creates a behavioral security engine bound to a policy and optional kernel controller.
func NewEngine(pol *config.Policy, ctrl ebpf.Controller) *Engine {
	susp := make(map[string]bool, len(pol.Detection.SuspiciousExecBinaries))
	for _, b := range pol.Detection.SuspiciousExecBinaries {
		susp[strings.ToLower(strings.TrimSpace(b))] = true
	}
	markers := make([]string, 0, len(pol.AIAgents.CmdlineMarkers))
	for _, m := range pol.AIAgents.CmdlineMarkers {
		m = strings.ToLower(strings.TrimSpace(m))
		if m != "" {
			markers = append(markers, m)
		}
	}

	return &Engine{
		policy:       pol,
		ctrl:         ctrl,
		killer:       defaultKillProcess,
		trees:        make(map[uint32]*treeState),
		suspBins:     susp,
		agentMarkers: markers,
		nowFn:        time.Now,
		inspectFn:    monitor.InspectProcess,
	}
}

// Evaluate processes one kernel Event and returns a Finding if noteworthy or malicious.
func (e *Engine) Evaluate(ev ebpf.Event) *Finding {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.totalEvents++
	now := e.nowFn()
	window := time.Duration(e.policy.Detection.WindowSeconds) * time.Second
	exfilWindow := time.Duration(e.policy.Detection.ExfilCorrelationSeconds) * time.Second

	pinfo := e.inspectFn(ev.PID)
	if pinfo.Comm == "" {
		pinfo.Comm = ev.Comm
	}
	if pinfo.PPID == 0 {
		pinfo.PPID = ev.PPID
	}

	// Group related child processes under their RootAgentPID when known
	treeKey := ev.RootAgentPID
	if treeKey == 0 {
		treeKey = ev.PID
	}

	st, ok := e.trees[treeKey]
	if !ok {
		st = &treeState{RootPID: treeKey}
		e.trees[treeKey] = st
	}

	// Confirm AI agent status via kernel tag OR cmdline markers (e.g. langchain, openai, mcp)
	if (ev.Flags & ebpf.TaintTrackedAgent) != 0 {
		st.ConfirmedAgent = true
	} else if e.matchesAgentCmdline(pinfo.Cmdline) {
		st.ConfirmedAgent = true
		if e.ctrl != nil {
			_ = e.ctrl.TrackAgentPID(ev.PID)
		}
	}

	var (
		ruleID     string
		category   string
		summary    string
		deltaRisk  int
		indicators []string
	)

	switch ev.EventType {
	case ebpf.EventSecretOpen:
		st.SecretOpens = pruneOld(st.SecretOpens, now, window)
		st.SecretOpens = append(st.SecretOpens, now)
		st.LastSecretTime = now
		st.LastSecretPath = ev.TargetPath

		ruleID = "AEGIS-SECRET-001"
		category = "SECRET_THEFT"
		deltaRisk = 45
		if st.ConfirmedAgent {
			deltaRisk = 65
			indicators = append(indicators, "tracked_ai_agent")
		}
		summary = fmt.Sprintf("Process %s (PID %d) attempted to open protected secret %q",
			ev.Comm, ev.PID, ev.TargetPath)

		if len(st.SecretOpens) >= e.policy.Detection.MaxSensitiveOpensInWindow {
			ruleID = "AEGIS-RECON-002"
			deltaRisk += 30
			indicators = append(indicators, fmt.Sprintf("secret_recon_burst=%d", len(st.SecretOpens)))
			summary = fmt.Sprintf("Secret harvesting burst (%d sensitive files in %ds) by %s (PID %d): %q",
				len(st.SecretOpens), e.policy.Detection.WindowSeconds, ev.Comm, ev.PID, ev.TargetPath)
		}

	case ebpf.EventExfilBlocked:
		ruleID = "AEGIS-EXFIL-001"
		category = "DATA_EXFILTRATION"
		deltaRisk = 90
		indicators = append(indicators, fmt.Sprintf("dst=%s:%d", ev.DstIP, ev.DstPort))
		if !st.LastSecretTime.IsZero() && now.Sub(st.LastSecretTime) <= exfilWindow {
			indicators = append(indicators, fmt.Sprintf("recent_secret=%s", st.LastSecretPath))
		}
		if ev.DstIP == "169.254.169.254" {
			ruleID = "AEGIS-SSRF-IMDS"
			summary = fmt.Sprintf("Blocked Cloud IMDS SSRF attempt by %s (PID %d) -> %s:%d",
				ev.Comm, ev.PID, ev.DstIP, ev.DstPort)
		} else {
			summary = fmt.Sprintf("Active secret exfiltration attempt by %s (PID %d) -> %s:%d",
				ev.Comm, ev.PID, ev.DstIP, ev.DstPort)
		}

	case ebpf.EventNetConnect:
		// Behavioral Read-then-Exfil correlation across child/sibling processes in the same agent tree
		if !st.LastSecretTime.IsZero() && now.Sub(st.LastSecretTime) <= exfilWindow {
			ruleID = "AEGIS-EXFIL-002"
			category = "DATA_EXFILTRATION"
			deltaRisk = 85
			indicators = append(indicators,
				fmt.Sprintf("dst=%s:%d", ev.DstIP, ev.DstPort),
				fmt.Sprintf("secret_read_ago=%s", now.Sub(st.LastSecretTime).Round(time.Millisecond)),
				fmt.Sprintf("secret_path=%s", st.LastSecretPath),
			)
			summary = fmt.Sprintf("Correlated Read-then-Exfil chain: %s (PID %d, root=%d) connected to %s:%d after reading %q",
				ev.Comm, ev.PID, treeKey, ev.DstIP, ev.DstPort, st.LastSecretPath)
		} else {
			// Routine outbound connection by tracked agent (low risk unless anomalous)
			return nil
		}

	case ebpf.EventExec:
		st.Execs = pruneOld(st.Execs, now, window)
		st.Execs = append(st.Execs, now)
		baseBin := strings.ToLower(filepath.Base(ev.TargetPath))

		if isFilelessOrTempPath(ev.TargetPath) {
			ruleID = "AEGIS-EXPLOIT-FILELESS"
			category = "ACTIVE_EXPLOIT"
			deltaRisk = 90
			indicators = append(indicators, "untrusted_exec_location", ev.TargetPath)
			summary = fmt.Sprintf("Suspicious execution from volatile/memory path by %s (PID %d): %s",
				ev.Comm, ev.PID, ev.TargetPath)
		} else if e.suspBins[baseBin] && st.ConfirmedAgent {
			ruleID = "AEGIS-AGENT-LOTL"
			category = "ROGUE_AGENT_BEHAVIOR"
			deltaRisk = 50
			indicators = append(indicators, "living_off_the_land", "binary="+baseBin)
			if !st.LastSecretTime.IsZero() && now.Sub(st.LastSecretTime) <= exfilWindow {
				deltaRisk = 85
				indicators = append(indicators, "post_secret_tool_spawn")
			}
			summary = fmt.Sprintf("AI agent tree (root PID %d) spawned high-risk utility %q (%s)",
				treeKey, baseBin, ev.TargetPath)
		} else if len(st.Execs) >= e.policy.Detection.MaxExecveBurst {
			ruleID = "AEGIS-ANOMALY-EXECBURST"
			category = "SYSCALL_ANOMALY"
			deltaRisk = 65
			indicators = append(indicators, fmt.Sprintf("execve_burst=%d", len(st.Execs)))
			summary = fmt.Sprintf("Anomalous execve storm (%d spawns in %ds) in process tree root PID %d",
				len(st.Execs), e.policy.Detection.WindowSeconds, treeKey)
		} else {
			return nil
		}

	case ebpf.EventFilelessMemfd:
		ruleID = "AEGIS-EXPLOIT-MEMFD"
		category = "ACTIVE_EXPLOIT"
		deltaRisk = 85
		indicators = append(indicators, "memfd_create", "name="+ev.ParentDir)
		summary = fmt.Sprintf("Fileless malware staging detected via memfd_create(%q) by %s (PID %d)",
			ev.ParentDir, ev.Comm, ev.PID)

	case ebpf.EventPtraceInject:
		ruleID = "AEGIS-EXPLOIT-PTRACE"
		category = "ACTIVE_EXPLOIT"
		deltaRisk = 95
		indicators = append(indicators, fmt.Sprintf("ptrace_req=%d", ev.AuxU16), fmt.Sprintf("target_pid=%d", ev.AuxU64))
		summary = fmt.Sprintf("Process injection / memory dump via ptrace(req=%d, target=%d) by %s (PID %d)",
			ev.AuxU16, ev.AuxU64, ev.Comm, ev.PID)

	case ebpf.EventKModuleLoad:
		ruleID = "AEGIS-EXPLOIT-ROOTKIT"
		category = "ACTIVE_EXPLOIT"
		deltaRisk = 100
		indicators = append(indicators, "kernel_module_load")
		summary = fmt.Sprintf("Unauthorized kernel module load attempt by %s (PID %d)", ev.Comm, ev.PID)

	case ebpf.EventPrivEscalation:
		ruleID = "AEGIS-EXPLOIT-PRIVESC"
		category = "ACTIVE_EXPLOIT"
		deltaRisk = 90
		indicators = append(indicators, fmt.Sprintf("from_uid=%d", ev.UID), fmt.Sprintf("to_uid=%d", ev.AuxU64))
		summary = fmt.Sprintf("Privilege escalation attempt setuid(%d) from UID %d by %s (PID %d)",
			ev.AuxU64, ev.UID, ev.Comm, ev.PID)

	case ebpf.EventNSEscape:
		ruleID = "AEGIS-EXPLOIT-ESCAPE"
		category = "CONTAINER_ESCAPE"
		deltaRisk = 80
		indicators = append(indicators, fmt.Sprintf("unshare_flags=0x%x", ev.AuxU64))
		summary = fmt.Sprintf("Namespace manipulation / container escape attempt via unshare(0x%x) by %s (PID %d)",
			ev.AuxU64, ev.Comm, ev.PID)

	default:
		return nil
	}

	// Accumulate behavioral risk score (capped at 100)
	st.RiskScore = minInt(100, st.RiskScore+deltaRisk)
	effectiveAction := ebpf.ActionName(ev.Action)

	// Userspace dynamic escalation: quarantine PID in kernel BPF map & optionally SIGKILL
	if st.RiskScore >= e.policy.Detection.KillThreshold && !st.Quarantined && e.policy.Mode != "audit" {
		st.Quarantined = true
		if e.ctrl != nil {
			_ = e.ctrl.QuarantinePID(ev.PID)
			if ev.RootAgentPID != 0 && ev.RootAgentPID != ev.PID {
				_ = e.ctrl.QuarantinePID(ev.RootAgentPID)
			}
		}
		if e.policy.Mode == "kill" && ev.Action != ebpf.ActionKilled {
			if err := e.killer(ev.PID); err == nil {
				effectiveAction = "KILLED"
			}
		} else if effectiveAction == "AUDIT" || effectiveAction == "ALERT" {
			effectiveAction = "BLOCKED"
		}
		indicators = append(indicators, "quarantined_in_kernel")
	}

	if st.RiskScore < e.policy.Detection.AlertThreshold && ev.Action == ebpf.ActionAudit {
		return nil
	}

	e.totalAlerts++
	switch effectiveAction {
	case "BLOCKED":
		e.totalBlocked++
	case "KILLED":
		e.totalKilled++
	}

	sev := scoreToSeverity(st.RiskScore, ev.Severity)

	return &Finding{
		Timestamp:   now.UTC(),
		RuleID:      ruleID,
		Category:    category,
		Severity:    sev,
		Action:      effectiveAction,
		RiskScore:   st.RiskScore,
		Summary:     summary,
		Indicators:  indicators,
		Event:       ev,
		ProcessInfo: pinfo,
	}
}

// Stats returns a snapshot of engine metrics.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return Stats{
		TotalEvents:  e.totalEvents,
		TotalAlerts:  e.totalAlerts,
		TotalBlocked: e.totalBlocked,
		TotalKilled:  e.totalKilled,
		TrackedTrees: len(e.trees),
	}
}

func (e *Engine) matchesAgentCmdline(cmdline string) bool {
	if cmdline == "" {
		return false
	}
	lower := strings.ToLower(cmdline)
	for _, m := range e.agentMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func isFilelessOrTempPath(p string) bool {
	return strings.HasPrefix(p, "/tmp/") ||
		strings.HasPrefix(p, "/dev/shm/") ||
		strings.HasPrefix(p, "memfd:") ||
		strings.HasPrefix(p, "/proc/self/fd/")
}

func pruneOld(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	cutoff := now.Add(-window)
	out := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}

func scoreToSeverity(score int, kernelSev uint32) string {
	if score >= 85 || kernelSev >= ebpf.SevCritical {
		return "CRITICAL"
	}
	if score >= 60 || kernelSev >= ebpf.SevHigh {
		return "HIGH"
	}
	if score >= 40 || kernelSev >= ebpf.SevMedium {
		return "MEDIUM"
	}
	return "LOW"
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func defaultKillProcess(pid uint32) error {
	if pid <= 1 {
		return fmt.Errorf("refusing to kill protected PID %d", pid)
	}
	proc, err := os.FindProcess(int(pid))
	if err != nil {
		return err
	}
	return proc.Kill()
}
