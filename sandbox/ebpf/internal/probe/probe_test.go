package probe

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEvaluateAllCapabilitiesReady(t *testing.T) {
	res := Evaluate(Deps{
		ProbeBPFSyscall: func() error { return nil },
		ReadFile: func(path string) ([]byte, error) {
			switch path {
			case "/proc/sys/net/core/bpf_jit_enable":
				return []byte("1\n"), nil
			case "/sys/bus/event_source/devices/uprobe/type":
				return []byte("7\n"), nil
			default:
				return nil, errors.New("enoent")
			}
		},
		IsDir: func(path string) bool {
			return path == "/sys/kernel/tracing/events"
		},
		FileReadable: func(path string) (int64, error) {
			if path == "/sys/kernel/btf/vmlinux" {
				return 4_000_000, nil
			}
			return 0, errors.New("enoent")
		},
	})

	if !res.OK || !res.BPFSyscall || !res.BPFJIT || !res.BTF || !res.UprobeEvents || !res.Tracefs {
		t.Fatalf("expected all capabilities true, got %+v", res)
	}
	if res.TracefsPath != "/sys/kernel/tracing" {
		t.Fatalf("unexpected tracefs_path: %q", res.TracefsPath)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("expected zero errors, got %v", res.Errors)
	}

	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	if !strings.Contains(string(raw), `"errors":[]`) {
		t.Fatalf("expected empty JSON array for errors, got %s", string(raw))
	}
}

func TestEvaluateMissingCapabilitiesAndDebugfsFallback(t *testing.T) {
	res := Evaluate(Deps{
		ProbeBPFSyscall: func() error { return errors.New("permission denied (EPERM)") },
		ReadFile: func(path string) ([]byte, error) {
			if path == "/proc/sys/net/core/bpf_jit_enable" {
				return []byte("0\n"), nil
			}
			return nil, errors.New("enoent")
		},
		IsDir: func(path string) bool {
			return path == "/sys/kernel/debug/tracing/events"
		},
		FileReadable: func(path string) (int64, error) {
			if path == "/sys/kernel/debug/tracing/uprobe_events" {
				return 0, nil
			}
			return 0, errors.New("enoent")
		},
	})

	if res.OK {
		t.Fatalf("expected ok=false when bpf_syscall and btf fail")
	}
	if res.BPFSyscall || res.BPFJIT || res.BTF {
		t.Fatalf("unexpected flags: %+v", res)
	}
	if !res.Tracefs || res.TracefsPath != "/sys/kernel/debug/tracing" {
		t.Fatalf("expected debugfs tracefs fallback, got %+v", res)
	}
	if !res.UprobeEvents {
		t.Fatalf("expected uprobe_events=true via tracefs fallback")
	}
	if len(res.Errors) < 3 {
		t.Fatalf("expected errors recorded for failed checks, got %v", res.Errors)
	}
}
