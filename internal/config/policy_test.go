package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultPolicyValid(t *testing.T) {
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("expected default policy to be valid, got: %v", err)
	}
	if p.Mode != "enforce" {
		t.Fatalf("expected default mode enforce, got %q", p.Mode)
	}
	if len(p.SensitiveFiles) == 0 || len(p.SensitiveDirs) == 0 {
		t.Fatal("expected non-empty default sensitive files and dirs")
	}
}

func TestParseIPv4CIDR(t *testing.T) {
	cases := []struct {
		in        string
		wantPref  uint32
		wantBytes [4]byte
		wantErr   bool
	}{
		{"127.0.0.0/8", 8, [4]byte{127, 0, 0, 0}, false},
		{"169.254.169.254", 32, [4]byte{169, 254, 169, 254}, false},
		{"192.168.1.42/24", 24, [4]byte{192, 168, 1, 0}, false},
		{"not-an-ip", 0, [4]byte{}, true},
		{"::1/128", 0, [4]byte{}, true},
	}

	for _, tc := range cases {
		got, err := ParseIPv4CIDR(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseIPv4CIDR(%q): expected error, got nil", tc.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseIPv4CIDR(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got.PrefixLen != tc.wantPref || got.IP != tc.wantBytes {
			t.Errorf("ParseIPv4CIDR(%q) = (%d, %v), want (%d, %v)",
				tc.in, got.PrefixLen, got.IP, tc.wantPref, tc.wantBytes)
		}
	}
}

func TestLoadPolicyFromFile(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "policy.yaml")
	content := `
version: "1.0"
mode: "kill"
sensitive_files:
  - ".env"
  - "id_rsa"
network:
  allowed_egress:
    - "127.0.0.0/8"
  blocked_egress:
    - "169.254.169.254/32"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	p, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if p.Mode != "kill" {
		t.Fatalf("expected mode kill, got %q", p.Mode)
	}
	if len(p.SensitiveFiles) != 2 {
		t.Fatalf("expected 2 sensitive files, got %d", len(p.SensitiveFiles))
	}
}

func TestInvalidModeRejected(t *testing.T) {
	p := DefaultPolicy()
	p.Mode = "destroy_everything"
	if err := p.Validate(); err == nil {
		t.Fatal("expected error for invalid mode")
	}
}
