package ebpf

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestRawEventSizeAndDecode(t *testing.T) {
	var raw RawEvent
	size := binary.Size(raw)
	if size != 400 {
		t.Fatalf("RawEvent ABI size mismatch: got %d bytes, want 400 bytes (must match bpf/headers/common.h)", size)
	}

	raw.TimestampNS = 123456789
	raw.PID = 4242
	raw.PPID = 1000
	raw.UID = 1000
	raw.RootAgentPID = 4000
	raw.EventType = EventExfilBlocked
	raw.Action = ActionBlocked
	raw.Severity = SevCritical
	raw.Flags = TaintTrackedAgent | TaintReadSecret
	raw.DstIP = [4]byte{185, 220, 101, 4}
	raw.DstPort = 443
	copy(raw.Comm[:], "curl")
	copy(raw.Filename[:], "id_rsa")
	copy(raw.ParentDir[:], ".ssh")
	copy(raw.AncestorDir[:], "alice")

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, &raw); err != nil {
		t.Fatal(err)
	}

	ev, err := DecodeEvent(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeEvent failed: %v", err)
	}

	if ev.PID != 4242 || ev.RootAgentPID != 4000 {
		t.Fatalf("unexpected PIDs: %+v", ev)
	}
	if ev.Comm != "curl" {
		t.Fatalf("expected comm curl, got %q", ev.Comm)
	}
	if ev.DstIP != "185.220.101.4" || ev.DstPort != 443 {
		t.Fatalf("unexpected dst: %s:%d", ev.DstIP, ev.DstPort)
	}
	if ev.TargetPath != ".../alice/.ssh/id_rsa" {
		t.Fatalf("unexpected reconstructed path: %q", ev.TargetPath)
	}
}
