//go:build !linux

package ebpf

import (
	"context"
	"errors"

	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/config"
)

// Controller defines the interface between the userspace detector and the kernel BPF maps.
type Controller interface {
	QuarantinePID(pid uint32) error
	TrackAgentPID(pid uint32) error
	LSMActive() bool
}

// Shield stub for non-Linux development hosts (use --simulate mode to test the engine).
type Shield struct{}

func CheckBPFLSM() bool { return false }

func LoadShield(_ *config.Policy) (*Shield, error) {
	return nil, errors.New("live eBPF kernel hooks require Linux (kernel 5.8+ with BTF); use --simulate to run the local demo mode on this OS")
}

func (s *Shield) LSMActive() bool                              { return false }
func (s *Shield) Run(_ context.Context, _ func(Event)) error   { return nil }
func (s *Shield) QuarantinePID(_ uint32) error                 { return nil }
func (s *Shield) TrackAgentPID(_ uint32) error                 { return nil }
func (s *Shield) Close() error                                 { return nil }
