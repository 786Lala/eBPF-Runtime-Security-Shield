//go:build linux

package monitor

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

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

// InspectProcess enriches a PID from /proc/<pid> and walks up to 5 ancestors.
func InspectProcess(pid uint32) ProcessInfo {
	info := ProcessInfo{PID: pid}
	if pid == 0 {
		return info
	}

	base := fmt.Sprintf("/proc/%d", pid)
	if raw, err := os.ReadFile(base + "/cmdline"); err == nil && len(raw) > 0 {
		info.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", " "))
	}
	if raw, err := os.ReadFile(base + "/comm"); err == nil {
		info.Comm = strings.TrimSpace(string(raw))
	}
	if exe, err := os.Readlink(base + "/exe"); err == nil {
		info.Exe = exe
	}
	if cwd, err := os.Readlink(base + "/cwd"); err == nil {
		info.Cwd = cwd
	}
	info.PPID = readPPID(pid)
	info.Lineage = buildLineage(pid, 5)
	return info
}

func readPPID(pid uint32) uint32 {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "PPid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, err := strconv.ParseUint(fields[1], 10, 32); err == nil {
					return uint32(v)
				}
			}
		}
	}
	return 0
}

func buildLineage(pid uint32, maxDepth int) []string {
	var chain []string
	cur := pid
	seen := make(map[uint32]bool)
	for i := 0; i < maxDepth && cur > 1 && !seen[cur]; i++ {
		seen[cur] = true
		comm := "?"
		if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", cur)); err == nil {
			comm = strings.TrimSpace(string(raw))
		}
		chain = append(chain, fmt.Sprintf("%s(%d)", comm, cur))
		cur = readPPID(cur)
	}
	return chain
}
