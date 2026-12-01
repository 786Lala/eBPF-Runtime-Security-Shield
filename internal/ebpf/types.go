package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// Constants mirrored 1:1 from bpf/headers/common.h
const (
	TaskCommLen = 16
	MaxNameLen  = 64
	MaxPathLen  = 128

	ModeAudit   uint32 = 0
	ModeEnforce uint32 = 1
	ModeKill    uint32 = 2

	EventSecretOpen     uint32 = 1
	EventNetConnect     uint32 = 2
	EventExec           uint32 = 3
	EventFilelessMemfd  uint32 = 4
	EventPtraceInject   uint32 = 5
	EventKModuleLoad    uint32 = 6
	EventPrivEscalation uint32 = 7
	EventNSEscape       uint32 = 8
	EventExfilBlocked   uint32 = 9

	ActionAudit   uint32 = 0
	ActionAlert   uint32 = 1
	ActionBlocked uint32 = 2
	ActionKilled  uint32 = 3

	SevInfo     uint32 = 1
	SevLow      uint32 = 2
	SevMedium   uint32 = 3
	SevHigh     uint32 = 4
	SevCritical uint32 = 5

	TaintNone           uint32 = 0x00
	TaintTrackedAgent   uint32 = 0x01
	TaintReadSecret     uint32 = 0x02
	TaintSuspiciousExec uint32 = 0x04
	TaintExfilAttempt   uint32 = 0x08
	TaintBlockedPID     uint32 = 0x10
)

// ShieldConfig mirrors struct shield_config in bpf/headers/common.h.
type ShieldConfig struct {
	Mode               uint32
	LSMActive          uint32
	BlockTaintedEgress uint32
	BlockIMDS          uint32
	BlockFilelessExec  uint32
	BlockPtrace        uint32
	BlockKModule       uint32
	StrictAgentMode    uint32
	ShieldPID          uint32
	Pad                uint32
}

// NameKey mirrors struct name_key (64 bytes).
type NameKey struct {
	Name [MaxNameLen]byte
}

// CommKey mirrors struct comm_key (16 bytes).
type CommKey struct {
	Comm [TaskCommLen]byte
}

// LPMIPv4Key mirrors struct lpm_ipv4_key (8 bytes).
type LPMIPv4Key struct {
	PrefixLen uint32
	Addr      [4]byte
}

// RawEvent mirrors struct shield_event (400 bytes, naturally aligned).
type RawEvent struct {
	TimestampNS  uint64
	PID          uint32
	TID          uint32
	PPID         uint32
	UID          uint32
	GID          uint32
	RootAgentPID uint32
	EventType    uint32
	Action       uint32
	Severity     uint32
	Flags        uint32
	DstIP        [4]byte // network byte order
	DstPort      uint16
	AuxU16       uint16
	AuxU64       uint64
	Comm         [TaskCommLen]byte
	Filename     [MaxNameLen]byte
	ParentDir    [MaxNameLen]byte
	AncestorDir  [MaxNameLen]byte
	Path         [MaxPathLen]byte
}

// Event is the decoded, ergonomic Go representation of a kernel telemetry record.
type Event struct {
	TimestampNS  uint64 `json:"timestamp_ns"`
	PID          uint32 `json:"pid"`
	TID          uint32 `json:"tid"`
	PPID         uint32 `json:"ppid"`
	UID          uint32 `json:"uid"`
	GID          uint32 `json:"gid"`
	RootAgentPID uint32 `json:"root_agent_pid"`
	EventType    uint32 `json:"event_type"`
	Action       uint32 `json:"action"`
	Severity     uint32 `json:"severity"`
	Flags        uint32 `json:"flags"`
	DstIP        string `json:"dst_ip,omitempty"`
	DstPort      uint16 `json:"dst_port,omitempty"`
	AuxU16       uint16 `json:"aux_u16,omitempty"`
	AuxU64       uint64 `json:"aux_u64,omitempty"`
	Comm         string `json:"comm"`
	Filename     string `json:"filename,omitempty"`
	ParentDir    string `json:"parent_dir,omitempty"`
	AncestorDir  string `json:"ancestor_dir,omitempty"`
	TargetPath   string `json:"target_path,omitempty"`
}

// DecodeEvent parses a raw ring buffer byte slice into an Event.
func DecodeEvent(raw []byte) (Event, error) {
	var r RawEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &r); err != nil {
		return Event{}, fmt.Errorf("decoding ringbuf event (%d bytes): %w", len(raw), err)
	}
	return r.ToEvent(), nil
}

// ToEvent converts fixed-size C byte arrays to clean Go strings and formatted paths.
func (r RawEvent) ToEvent() Event {
	ev := Event{
		TimestampNS:  r.TimestampNS,
		PID:          r.PID,
		TID:          r.TID,
		PPID:         r.PPID,
		UID:          r.UID,
		GID:          r.GID,
		RootAgentPID: r.RootAgentPID,
		EventType:    r.EventType,
		Action:       r.Action,
		Severity:     r.Severity,
		Flags:        r.Flags,
		DstPort:      r.DstPort,
		AuxU16:       r.AuxU16,
		AuxU64:       r.AuxU64,
		Comm:         cString(r.Comm[:]),
		Filename:     cString(r.Filename[:]),
		ParentDir:    cString(r.ParentDir[:]),
		AncestorDir:  cString(r.AncestorDir[:]),
	}

	if r.DstIP != [4]byte{} {
		ev.DstIP = net.IP(r.DstIP[:]).String()
	}

	rawPath := cString(r.Path[:])
	if rawPath != "" {
		ev.TargetPath = rawPath
	} else {
		ev.TargetPath = ReconstructPath(ev.AncestorDir, ev.ParentDir, ev.Filename)
	}

	return ev
}

// ReconstructPath assembles a readable VFS path from dentry hierarchy components.
func ReconstructPath(ancestor, parent, filename string) string {
	var parts []string
	for _, seg := range []string{ancestor, parent, filename} {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "/" {
			continue
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return ""
	}
	if ancestor == "/" || (ancestor == "" && parent == "/") {
		return "/" + strings.Join(parts, "/")
	}
	return ".../" + strings.Join(parts, "/")
}

func MakeNameKey(s string) NameKey {
	var k NameKey
	copy(k.Name[:MaxNameLen-1], s)
	return k
}

func MakeCommKey(s string) CommKey {
	var k CommKey
	copy(k.Comm[:TaskCommLen-1], s)
	return k
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

func EventTypeName(t uint32) string {
	switch t {
	case EventSecretOpen:
		return "SECRET_FILE_ACCESS"
	case EventNetConnect:
		return "OUTBOUND_CONNECT"
	case EventExec:
		return "PROCESS_EXEC"
	case EventFilelessMemfd:
		return "FILELESS_MEMFD"
	case EventPtraceInject:
		return "PTRACE_INJECTION"
	case EventKModuleLoad:
		return "KERNEL_MODULE_LOAD"
	case EventPrivEscalation:
		return "PRIVILEGE_ESCALATION"
	case EventNSEscape:
		return "NAMESPACE_ESCAPE"
	case EventExfilBlocked:
		return "DATA_EXFILTRATION"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", t)
	}
}

func ActionName(a uint32) string {
	switch a {
	case ActionAudit:
		return "AUDIT"
	case ActionAlert:
		return "ALERT"
	case ActionBlocked:
		return "BLOCKED"
	case ActionKilled:
		return "KILLED"
	default:
		return "UNKNOWN"
	}
}

func SeverityName(s uint32) string {
	switch s {
	case SevInfo:
		return "INFO"
	case SevLow:
		return "LOW"
	case SevMedium:
		return "MEDIUM"
	case SevHigh:
		return "HIGH"
	case SevCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}
