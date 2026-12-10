package cli

import (
	"errors"
	"testing"
)

func TestParseArgsDefaults(t *testing.T) {
	cfg, err := ParseArgs(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Probe {
		t.Fatalf("expected Probe=false")
	}
	if cfg.TargetUID != -1 {
		t.Fatalf("expected TargetUID=-1, got %d", cfg.TargetUID)
	}
	if cfg.RootPID != 0 {
		t.Fatalf("expected RootPID=0, got %d", cfg.RootPID)
	}
	if cfg.LibSSL != "" || cfg.NodeBin != "" || cfg.LibGnuTLS != "" {
		t.Fatalf("expected empty library paths by default, got %+v", cfg)
	}
}

func TestParseArgsFullFlags(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--target-uid", "1000",
		"--root-pid", "4242",
		"--libssl", "/custom/libssl.so.3",
		"--node-bin", "/usr/local/bin/node",
		"--libgnutls", "/custom/libgnutls.so.30",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.TargetUID != 1000 || cfg.RootPID != 4242 {
		t.Fatalf("unexpected filter flags: %+v", cfg)
	}
	if cfg.LibSSL != "/custom/libssl.so.3" || cfg.NodeBin != "/usr/local/bin/node" || cfg.LibGnuTLS != "/custom/libgnutls.so.30" {
		t.Fatalf("unexpected library overrides: %+v", cfg)
	}
}

func TestParseArgsProbeAndValidation(t *testing.T) {
	cfg, err := ParseArgs([]string{"--probe"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.Probe {
		t.Fatalf("expected Probe=true")
	}

	if _, err := ParseArgs([]string{"--target-uid", "-2"}); err == nil {
		t.Fatalf("expected error for --target-uid -2")
	}
	if _, err := ParseArgs([]string{"--root-pid", "-5"}); err == nil {
		t.Fatalf("expected error for --root-pid -5")
	}
	if _, err := ParseArgs([]string{"extra-arg"}); err == nil {
		t.Fatalf("expected error for positional argument")
	}
	if _, err := ParseArgs([]string{"--unknown-flag"}); err == nil {
		t.Fatalf("expected error for unknown flag")
	}
}

func TestResolveLibrariesAutoDiscoveryUbuntu2404(t *testing.T) {
	existing := map[string]bool{
		"/usr/lib/aarch64-linux-gnu/libssl.so.3":        true,
		"/usr/local/bin/node":                           true,
		"/usr/lib/aarch64-linux-gnu/libgnutls.so.30.37": true,
		"/usr/lib/aarch64-linux-gnu/libgnutls.so.30":    true,
	}
	symlinks := map[string]string{
		"/usr/lib/aarch64-linux-gnu/libgnutls.so.30": "/usr/lib/aarch64-linux-gnu/libgnutls.so.30.37",
	}

	deps := DiscoveryDeps{
		FileExists: func(p string) bool { return existing[p] },
		Glob:       func(string) ([]string, error) { return nil, nil },
		LookPath: func(file string) (string, error) {
			if file == "node" {
				return "/usr/local/bin/node", nil
			}
			return "", errors.New("not found")
		},
		EvalLinks: func(p string) (string, error) {
			if dst, ok := symlinks[p]; ok {
				return dst, nil
			}
			return p, nil
		},
	}

	resolved := ResolveLibrariesWithDeps(Config{}, deps)
	if resolved.LibSSL != "/usr/lib/aarch64-linux-gnu/libssl.so.3" {
		t.Fatalf("unexpected libssl: %q", resolved.LibSSL)
	}
	if resolved.NodeBin != "/usr/local/bin/node" {
		t.Fatalf("unexpected node: %q", resolved.NodeBin)
	}
	if resolved.LibGnuTLS != "/usr/lib/aarch64-linux-gnu/libgnutls.so.30.37" {
		t.Fatalf("unexpected libgnutls: %q", resolved.LibGnuTLS)
	}
}

func TestResolveLibrariesSkipsMissingAndRespectsNone(t *testing.T) {
	deps := DiscoveryDeps{
		FileExists: func(string) bool { return false },
		Glob:       func(string) ([]string, error) { return nil, nil },
		LookPath:   func(string) (string, error) { return "", errors.New("not found") },
		EvalLinks:  func(p string) (string, error) { return p, nil },
	}

	resolved := ResolveLibrariesWithDeps(Config{LibSSL: "none"}, deps)
	if resolved.LibSSL != "" || resolved.NodeBin != "" || resolved.LibGnuTLS != "" {
		t.Fatalf("expected all missing/disabled libs to resolve to empty, got %+v", resolved)
	}
}
