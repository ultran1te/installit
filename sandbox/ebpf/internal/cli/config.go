package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Config holds parsed CLI arguments for installit-ebpf.
type Config struct {
	Probe     bool
	TargetUID int
	RootPID   int
	LibSSL    string
	NodeBin   string
	LibGnuTLS string
}

// Default Ubuntu 24.04 (amd64 and arm64) search candidates for TLS libraries and Node.js.
var (
	DefaultLibSSLCandidates = []string{
		"/usr/lib/x86_64-linux-gnu/libssl.so.3",
		"/usr/lib/aarch64-linux-gnu/libssl.so.3",
		"/lib/x86_64-linux-gnu/libssl.so.3",
		"/lib/aarch64-linux-gnu/libssl.so.3",
		"/usr/lib/x86_64-linux-gnu/libssl.so.1.1",
		"/usr/lib/aarch64-linux-gnu/libssl.so.1.1",
		"/lib/x86_64-linux-gnu/libssl.so.1.1",
		"/lib/aarch64-linux-gnu/libssl.so.1.1",
	}

	DefaultLibSSLGlobs = []string{
		"/usr/lib/*/libssl.so*",
		"/lib/*/libssl.so*",
		"/usr/lib/libssl.so*",
	}

	DefaultNodeCandidates = []string{
		"/usr/local/bin/node",
		"/usr/bin/node",
	}

	DefaultLibGnuTLSCandidates = []string{
		"/usr/lib/x86_64-linux-gnu/libgnutls.so.30",
		"/usr/lib/aarch64-linux-gnu/libgnutls.so.30",
		"/lib/x86_64-linux-gnu/libgnutls.so.30",
		"/lib/aarch64-linux-gnu/libgnutls.so.30",
	}

	DefaultLibGnuTLSGlobs = []string{
		"/usr/lib/*/libgnutls.so*",
		"/lib/*/libgnutls.so*",
		"/usr/lib/libgnutls.so*",
	}
)

// ParseArgs parses command-line flags without touching global flag.CommandLine.
func ParseArgs(args []string) (Config, error) {
	cfg := Config{
		TargetUID: -1,
		RootPID:   0,
	}

	fs := flag.NewFlagSet("installit-ebpf", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	fs.BoolVar(&cfg.Probe, "probe", false, "Probe kernel eBPF/BTF/uprobe/tracefs capabilities and exit 0")
	fs.IntVar(&cfg.TargetUID, "target-uid", -1, "Target UID to trace (-1 disables UID filtering)")
	fs.IntVar(&cfg.RootPID, "root-pid", 0, "Root PID whose process tree to trace (0 disables PID filtering)")
	fs.StringVar(&cfg.LibSSL, "libssl", "", "Path to OpenSSL libssl.so* (auto-discovered if omitted)")
	fs.StringVar(&cfg.NodeBin, "node-bin", "", "Path to node binary with static OpenSSL symbols (auto-discovered if omitted)")
	fs.StringVar(&cfg.LibGnuTLS, "libgnutls", "", "Path to GnuTLS libgnutls.so* (auto-discovered if omitted)")

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if fs.NArg() > 0 {
		return cfg, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}
	if cfg.TargetUID < -1 {
		return cfg, errors.New("--target-uid must be >= -1")
	}
	if cfg.RootPID < 0 {
		return cfg, errors.New("--root-pid must be >= 0")
	}

	return cfg, nil
}

// DiscoveryDeps abstracts filesystem/PATH lookups for deterministic unit testing.
type DiscoveryDeps struct {
	FileExists func(path string) bool
	Glob       func(pattern string) ([]string, error)
	LookPath   func(file string) (string, error)
	EvalLinks  func(path string) (string, error)
}

func defaultDiscoveryDeps() DiscoveryDeps {
	return DiscoveryDeps{
		FileExists: func(path string) bool {
			info, err := os.Stat(path)
			return err == nil && !info.IsDir()
		},
		Glob:      filepath.Glob,
		LookPath:  exec.LookPath,
		EvalLinks: filepath.EvalSymlinks,
	}
}

// ResolveLibraries fills in any omitted library/binary paths using standard Ubuntu 24.04 locations.
// Missing libraries remain empty strings so the loader skips them gracefully.
func ResolveLibraries(cfg Config) Config {
	return ResolveLibrariesWithDeps(cfg, defaultDiscoveryDeps())
}

// ResolveLibrariesWithDeps resolves library paths using injected lookup functions.
func ResolveLibrariesWithDeps(cfg Config, deps DiscoveryDeps) Config {
	out := cfg
	out.LibSSL = resolveTarget(cfg.LibSSL, DefaultLibSSLCandidates, DefaultLibSSLGlobs, "", deps)
	out.NodeBin = resolveTarget(cfg.NodeBin, DefaultNodeCandidates, nil, "node", deps)
	out.LibGnuTLS = resolveTarget(cfg.LibGnuTLS, DefaultLibGnuTLSCandidates, DefaultLibGnuTLSGlobs, "", deps)
	return out
}

func resolveTarget(explicit string, candidates, globs []string, pathBin string, deps DiscoveryDeps) string {
	trimmed := strings.TrimSpace(explicit)
	if strings.EqualFold(trimmed, "none") || strings.EqualFold(trimmed, "off") {
		return ""
	}
	if trimmed != "" {
		if resolved, err := deps.EvalLinks(trimmed); err == nil && deps.FileExists(resolved) {
			return resolved
		}
		return trimmed
	}

	if pathBin != "" && deps.LookPath != nil {
		if found, err := deps.LookPath(pathBin); err == nil && deps.FileExists(found) {
			if resolved, err := deps.EvalLinks(found); err == nil && deps.FileExists(resolved) {
				return resolved
			}
			return found
		}
	}

	for _, cand := range candidates {
		if deps.FileExists(cand) {
			if resolved, err := deps.EvalLinks(cand); err == nil && deps.FileExists(resolved) {
				return resolved
			}
			return cand
		}
	}

	if deps.Glob != nil {
		for _, pattern := range globs {
			matches, err := deps.Glob(pattern)
			if err != nil {
				continue
			}
			for _, m := range matches {
				if deps.FileExists(m) {
					if resolved, err := deps.EvalLinks(m); err == nil && deps.FileExists(resolved) {
						return resolved
					}
					return m
				}
			}
		}
	}

	return ""
}
