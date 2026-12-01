package config

import (
	"fmt"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Policy represents the complete Aegis eBPF Runtime Security Shield policy.
type Policy struct {
	Version        string          `yaml:"version"`
	Mode           string          `yaml:"mode"` // audit | enforce | kill
	BPFObject      string          `yaml:"bpf_object"`
	AuditLog       string          `yaml:"audit_log"`
	MetricsAddr    string          `yaml:"metrics_addr"`
	WebhookURL     string          `yaml:"webhook_url"`
	SensitiveFiles []string        `yaml:"sensitive_files"`
	SensitiveDirs  []string        `yaml:"sensitive_dirs"`
	AIAgents       AIAgentConfig   `yaml:"ai_agents"`
	TrustedComms   []string        `yaml:"trusted_comms"`
	Network        NetworkConfig   `yaml:"network"`
	Detection      DetectionConfig `yaml:"detection"`
}

// AIAgentConfig identifies local AI agent runtimes and frameworks.
type AIAgentConfig struct {
	Comms              []string `yaml:"comms"`
	CmdlineMarkers     []string `yaml:"cmdline_markers"`
	StrictCommMatching bool     `yaml:"strict_comm_matching"`
}

// NetworkConfig defines kernel LPM trie egress guardrails.
type NetworkConfig struct {
	BlockTaintedEgress bool     `yaml:"block_tainted_egress"`
	BlockIMDS          bool     `yaml:"block_imds"`
	AllowedEgress      []string `yaml:"allowed_egress"`
	BlockedEgress      []string `yaml:"blocked_egress"`
	SuspiciousPorts    []uint16 `yaml:"suspicious_ports"`
}

// DetectionConfig tunes the userspace behavioral anomaly & exploit engine.
type DetectionConfig struct {
	WindowSeconds             int      `yaml:"window_seconds"`
	ExfilCorrelationSeconds   int      `yaml:"exfil_correlation_seconds"`
	MaxSensitiveOpensInWindow int      `yaml:"max_sensitive_opens_in_window"`
	MaxExecveBurst            int      `yaml:"max_execve_burst"`
	AlertThreshold            int      `yaml:"alert_threshold"`
	KillThreshold             int      `yaml:"kill_threshold"`
	BlockFilelessExec         bool     `yaml:"block_fileless_exec"`
	BlockPtraceInjection      bool     `yaml:"block_ptrace_injection"`
	BlockKernelModuleLoad     bool     `yaml:"block_kernel_module_load"`
	SuspiciousExecBinaries    []string `yaml:"suspicious_exec_binaries"`
}

// DefaultPolicy returns a safe, comprehensive default policy if no YAML file is provided.
func DefaultPolicy() *Policy {
	return &Policy{
		Version:   "1.0",
		Mode:      "enforce",
		BPFObject: "build/shield.bpf.o",
		SensitiveFiles: []string{
			".env", ".env.local", ".env.production", "id_rsa", "id_ed25519",
			"credentials", "credentials.json", "shadow", "gshadow", "sudoers",
			".netrc", ".npmrc", ".pypirc", "kubeconfig", "secrets.yaml", "wallet.dat",
		},
		SensitiveDirs: []string{
			".ssh", ".aws", ".gnupg", ".kube", ".azure", ".docker", "gcloud", "kubernetes.io", "secrets",
		},
		AIAgents: AIAgentConfig{
			Comms: []string{
				"claude", "codex", "cursor", "aider", "autogpt", "openclaw",
				"langchain", "crewai", "ollama", "mcp-server", "agent", "python3", "python", "node",
			},
			CmdlineMarkers: []string{
				"langchain", "autogpt", "crewai", "openai", "anthropic", "mcp", "agent", "claude", "codex",
			},
			StrictCommMatching: true,
		},
		TrustedComms: []string{
			"sshd", "sudo", "su", "login", "passwd", "systemd", "systemd-logind", "aegis-shield",
		},
		Network: NetworkConfig{
			BlockTaintedEgress: true,
			BlockIMDS:          true,
			AllowedEgress:      []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
			BlockedEgress:      []string{"169.254.169.254/32"},
			SuspiciousPorts:    []uint16{4444, 4445, 1337, 31337, 6667, 9001},
		},
		Detection: DetectionConfig{
			WindowSeconds:             60,
			ExfilCorrelationSeconds:   30,
			MaxSensitiveOpensInWindow: 3,
			MaxExecveBurst:            25,
			AlertThreshold:            45,
			KillThreshold:             80,
			BlockFilelessExec:         true,
			BlockPtraceInjection:      true,
			BlockKernelModuleLoad:     true,
			SuspiciousExecBinaries:    []string{"nc", "ncat", "netcat", "socat", "curl", "wget", "base64", "scp", "nsenter", "unshare"},
		},
	}
}

// Load reads, parses, and validates a YAML policy file.
func Load(path string) (*Policy, error) {
	if path == "" {
		return DefaultPolicy(), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading policy file %q: %w", path, err)
	}

	p := DefaultPolicy()
	if err := yaml.Unmarshal(raw, p); err != nil {
		return nil, fmt.Errorf("parsing policy YAML %q: %w", path, err)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("invalid policy %q: %w", path, err)
	}
	return p, nil
}

// Validate normalizes and validates policy fields and CIDR expressions.
func (p *Policy) Validate() error {
	p.Mode = strings.ToLower(strings.TrimSpace(p.Mode))
	switch p.Mode {
	case "audit", "enforce", "kill":
	default:
		return fmt.Errorf("mode must be one of audit, enforce, kill (got %q)", p.Mode)
	}

	if p.Detection.WindowSeconds <= 0 {
		p.Detection.WindowSeconds = 60
	}
	if p.Detection.ExfilCorrelationSeconds <= 0 {
		p.Detection.ExfilCorrelationSeconds = 30
	}
	if p.Detection.MaxSensitiveOpensInWindow <= 0 {
		p.Detection.MaxSensitiveOpensInWindow = 3
	}
	if p.Detection.MaxExecveBurst <= 0 {
		p.Detection.MaxExecveBurst = 25
	}
	if p.Detection.AlertThreshold <= 0 || p.Detection.AlertThreshold > 100 {
		p.Detection.AlertThreshold = 45
	}
	if p.Detection.KillThreshold <= 0 || p.Detection.KillThreshold > 100 {
		p.Detection.KillThreshold = 80
	}

	for _, cidr := range p.Network.AllowedEgress {
		if _, err := ParseIPv4CIDR(cidr); err != nil {
			return fmt.Errorf("allowed_egress %q: %w", cidr, err)
		}
	}
	for _, cidr := range p.Network.BlockedEgress {
		if _, err := ParseIPv4CIDR(cidr); err != nil {
			return fmt.Errorf("blocked_egress %q: %w", cidr, err)
		}
	}
	return nil
}

// IPv4CIDR represents a parsed IPv4 CIDR block for kernel LPM trie loading.
type IPv4CIDR struct {
	PrefixLen uint32
	IP        [4]byte
}

// ParseIPv4CIDR parses either a CIDR ("10.0.0.0/8") or single IPv4 address ("169.254.169.254").
func ParseIPv4CIDR(raw string) (IPv4CIDR, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "/") {
		raw += "/32"
	}
	ip, ipNet, err := net.ParseCIDR(raw)
	if err != nil {
		return IPv4CIDR{}, fmt.Errorf("invalid CIDR: %w", err)
	}
	v4 := ip.To4()
	if v4 == nil {
		return IPv4CIDR{}, fmt.Errorf("only IPv4 CIDRs are supported in LPM trie (got %q)", raw)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return IPv4CIDR{}, fmt.Errorf("unexpected mask length %d for IPv4", bits)
	}
	var out IPv4CIDR
	out.PrefixLen = uint32(ones)
	masked := ipNet.IP.To4()
	copy(out.IP[:], masked)
	return out, nil
}
