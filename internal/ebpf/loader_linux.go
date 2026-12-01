//go:build linux

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/config"
)

// Controller defines the interface between the userspace detector and the kernel BPF maps.
type Controller interface {
	QuarantinePID(pid uint32) error
	TrackAgentPID(pid uint32) error
	LSMActive() bool
}

// Shield manages the lifecycle of the eBPF programs, links, maps, and ring buffer reader.
type Shield struct {
	coll      *ebpf.Collection
	links     []link.Link
	reader    *ringbuf.Reader
	lsmActive bool
}

// CheckBPFLSM returns true if the running Linux kernel has BPF enabled in /sys/kernel/security/lsm.
func CheckBPFLSM() bool {
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	for _, item := range strings.Split(strings.TrimSpace(string(data)), ",") {
		if strings.TrimSpace(item) == "bpf" {
			return true
		}
	}
	return false
}

// LoadShield loads the compiled eBPF ELF object, populates policy maps, and attaches kernel hooks.
func LoadShield(pol *config.Policy) (*Shield, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("removing memlock rlimit (are you running as root / CAP_BPF?): %w", err)
	}

	spec, err := ebpf.LoadCollectionSpec(pol.BPFObject)
	if err != nil {
		return nil, fmt.Errorf("loading eBPF ELF %q (run `make bpf` first): %w", pol.BPFObject, err)
	}

	lsmActive := CheckBPFLSM()
	if !lsmActive {
		// Remove LSM programs from spec so Collection loading succeeds on non-LSM kernels
		delete(spec.Programs, "lsm_file_open")
		delete(spec.Programs, "lsm_socket_connect")
		delete(spec.Programs, "lsm_bprm_check_security")
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("eBPF verifier error:\n%+v", ve)
		}
		return nil, fmt.Errorf("creating eBPF collection: %w", err)
	}

	s := &Shield{
		coll:      coll,
		lsmActive: lsmActive,
	}

	if err := s.populateMaps(pol); err != nil {
		s.Close()
		return nil, fmt.Errorf("populating BPF maps: %w", err)
	}

	if err := s.attachPrograms(); err != nil {
		s.Close()
		return nil, fmt.Errorf("attaching eBPF programs: %w", err)
	}

	eventsMap, ok := coll.Maps["events"]
	if !ok {
		s.Close()
		return nil, fmt.Errorf("missing required BPF ringbuf map 'events'")
	}

	rd, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("opening BPF ringbuf reader: %w", err)
	}
	s.reader = rd

	return s, nil
}

func (s *Shield) LSMActive() bool {
	return s.lsmActive
}

func (s *Shield) populateMaps(pol *config.Policy) error {
	// 1. Runtime configuration
	cfg := ShieldConfig{
		Mode:               modeToUint32(pol.Mode),
		LSMActive:          boolToU32(s.lsmActive),
		BlockTaintedEgress: boolToU32(pol.Network.BlockTaintedEgress),
		BlockIMDS:          boolToU32(pol.Network.BlockIMDS),
		BlockFilelessExec:  boolToU32(pol.Detection.BlockFilelessExec),
		BlockPtrace:        boolToU32(pol.Detection.BlockPtraceInjection),
		BlockKModule:       boolToU32(pol.Detection.BlockKernelModuleLoad),
		StrictAgentMode:    boolToU32(pol.AIAgents.StrictCommMatching),
		ShieldPID:          uint32(os.Getpid()),
	}
	if m := s.coll.Maps["runtime_cfg"]; m != nil {
		if err := m.Put(uint32(0), cfg); err != nil {
			return fmt.Errorf("updating runtime_cfg: %w", err)
		}
	}

	// 2. Sensitive filenames
	if m := s.coll.Maps["sensitive_files"]; m != nil {
		for _, f := range pol.SensitiveFiles {
			f = strings.TrimSpace(f)
			if f == "" {
				continue
			}
			if err := m.Put(MakeNameKey(f), SevCritical); err != nil {
				return fmt.Errorf("adding sensitive file %q: %w", f, err)
			}
		}
	}

	// 3. Sensitive directories
	if m := s.coll.Maps["sensitive_dirs"]; m != nil {
		for _, d := range pol.SensitiveDirs {
			d = strings.TrimSpace(d)
			if d == "" {
				continue
			}
			if err := m.Put(MakeNameKey(d), SevCritical); err != nil {
				return fmt.Errorf("adding sensitive dir %q: %w", d, err)
			}
		}
	}

	// 4. AI agent comms
	if m := s.coll.Maps["agent_comms"]; m != nil {
		for _, c := range pol.AIAgents.Comms {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			if err := m.Put(MakeCommKey(c), uint32(1)); err != nil {
				return fmt.Errorf("adding agent comm %q: %w", c, err)
			}
		}
	}

	// 5. Trusted comms
	if m := s.coll.Maps["trusted_comms"]; m != nil {
		for _, c := range pol.TrustedComms {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			if err := m.Put(MakeCommKey(c), uint32(1)); err != nil {
				return fmt.Errorf("adding trusted comm %q: %w", c, err)
			}
		}
	}

	// 6. Allowed egress LPM trie
	if m := s.coll.Maps["allowed_egress_lpm"]; m != nil {
		for _, cidrStr := range pol.Network.AllowedEgress {
			cidr, err := config.ParseIPv4CIDR(cidrStr)
			if err != nil {
				return err
			}
			key := LPMIPv4Key{PrefixLen: cidr.PrefixLen, Addr: cidr.IP}
			if err := m.Put(key, uint32(1)); err != nil {
				return fmt.Errorf("adding allowed egress %q: %w", cidrStr, err)
			}
		}
	}

	// 7. Blocked egress LPM trie
	if m := s.coll.Maps["blocked_egress_lpm"]; m != nil {
		for _, cidrStr := range pol.Network.BlockedEgress {
			cidr, err := config.ParseIPv4CIDR(cidrStr)
			if err != nil {
				return err
			}
			key := LPMIPv4Key{PrefixLen: cidr.PrefixLen, Addr: cidr.IP}
			if err := m.Put(key, uint32(1)); err != nil {
				return fmt.Errorf("adding blocked egress %q: %w", cidrStr, err)
			}
		}
	}

	// 8. Suspicious ports
	if m := s.coll.Maps["suspicious_ports"]; m != nil {
		for _, port := range pol.Network.SuspiciousPorts {
			if err := m.Put(port, uint32(1)); err != nil {
				return fmt.Errorf("adding suspicious port %d: %w", port, err)
			}
		}
	}

	return nil
}

func (s *Shield) attachPrograms() error {
	// Attach BPF LSM hooks if available
	if s.lsmActive {
		lsmProgs := []string{"lsm_file_open", "lsm_socket_connect", "lsm_bprm_check_security"}
		for _, name := range lsmProgs {
			prog := s.coll.Programs[name]
			if prog == nil {
				continue
			}
			l, err := link.AttachLSM(link.LSMOptions{Program: prog})
			if err != nil {
				return fmt.Errorf("attaching LSM program %q: %w", name, err)
			}
			s.links = append(s.links, l)
		}
	}

	// Attach process lifecycle & exploit detection tracepoints
	type tpSpec struct {
		prog  string
		group string
		name  string
		opt   bool
	}

	tps := []tpSpec{
		{"tp_sched_process_fork", "sched", "sched_process_fork", false},
		{"tp_sched_process_exit", "sched", "sched_process_exit", false},
		{"tp_sys_enter_openat", "syscalls", "sys_enter_openat", false},
		{"tp_sys_enter_connect", "syscalls", "sys_enter_connect", false},
		{"tp_sys_enter_execve", "syscalls", "sys_enter_execve", false},
		{"tp_sys_enter_memfd_create", "syscalls", "sys_enter_memfd_create", true},
		{"tp_sys_enter_ptrace", "syscalls", "sys_enter_ptrace", true},
		{"tp_sys_enter_init_module", "syscalls", "sys_enter_init_module", true},
		{"tp_sys_enter_finit_module", "syscalls", "sys_enter_finit_module", true},
		{"tp_sys_enter_setuid", "syscalls", "sys_enter_setuid", true},
		{"tp_sys_enter_unshare", "syscalls", "sys_enter_unshare", true},
	}

	for _, tp := range tps {
		prog := s.coll.Programs[tp.prog]
		if prog == nil {
			continue
		}
		l, err := link.Tracepoint(tp.group, tp.name, prog, nil)
		if err != nil {
			if tp.opt {
				continue
			}
			return fmt.Errorf("attaching tracepoint %s/%s: %w", tp.group, tp.name, err)
		}
		s.links = append(s.links, l)
	}

	return nil
}

// Run streams events from the BPF ring buffer until ctx is cancelled.
func (s *Shield) Run(ctx context.Context, handler func(Event)) error {
	go func() {
		<-ctx.Done()
		_ = s.reader.Close()
	}()

	for {
		rec, err := s.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("reading ringbuf event: %w", err)
		}
		ev, err := DecodeEvent(rec.RawSample)
		if err != nil {
			continue
		}
		handler(ev)
	}
}

// QuarantinePID dynamically adds a rogue PID to the kernel blocked_pids map.
func (s *Shield) QuarantinePID(pid uint32) error {
	if s.coll == nil {
		return nil
	}
	m := s.coll.Maps["blocked_pids"]
	if m == nil {
		return nil
	}
	return m.Put(pid, uint32(1))
}

// TrackAgentPID dynamically tags an existing PID as an AI agent in kernel space.
func (s *Shield) TrackAgentPID(pid uint32) error {
	if s.coll == nil {
		return nil
	}
	m := s.coll.Maps["tracked_agents"]
	if m == nil {
		return nil
	}
	type agentState struct {
		RootAgentPID    uint32
		TaintFlags      uint32
		SecretAccessCnt uint32
		ExecCnt         uint32
		FirstSeenNS     uint64
		LastSecretNS    uint64
	}
	st := agentState{
		RootAgentPID: pid,
		TaintFlags:   TaintTrackedAgent,
	}
	return m.Put(pid, st)
}

// Close detaches all eBPF programs and releases kernel resources cleanly.
func (s *Shield) Close() error {
	if s.reader != nil {
		_ = s.reader.Close()
	}
	for _, l := range s.links {
		_ = l.Close()
	}
	if s.coll != nil {
		s.coll.Close()
	}
	return nil
}

func modeToUint32(mode string) uint32 {
	switch strings.ToLower(mode) {
	case "audit":
		return ModeAudit
	case "kill":
		return ModeKill
	default:
		return ModeEnforce
	}
}

func boolToU32(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}
