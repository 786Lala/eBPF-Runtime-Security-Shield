//go:build !linux

package monitor

import "fmt"

// ProcessInfo holds userspace /proc enrichment for a PID.
type ProcessInfo struct {
	PID     uint32   `json:"pid"`
	PPID    uint32   `json:"ppid"`
	Comm    string   `json:"comm"`
	Exe     string   `json:"exe,omitempty"`
	Cmdline string   `json:"cmdline,omitempty"`
	Cwd     string   `json:"cwd,omitempty"`
	Lineage []string `json:"lineage,omitempty"`
}

// InspectProcess returns basic metadata on non-Linux hosts.
func InspectProcess(pid uint32) ProcessInfo {
	return ProcessInfo{
		PID:     pid,
		Lineage: []string{fmt.Sprintf("pid(%d)", pid)},
	}
}
