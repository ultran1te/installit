package probe

import (
	"fmt"
	"strconv"
	"strings"
)

// Result matches the exact JSON output contract of `installit-ebpf --probe`.
type Result struct {
	OK           bool     `json:"ok"`
	BPFSyscall   bool     `json:"bpf_syscall"`
	BPFJIT       bool     `json:"bpf_jit"`
	BTF          bool     `json:"btf"`
	UprobeEvents bool     `json:"uprobe_events"`
	Tracefs      bool     `json:"tracefs"`
	TracefsPath  string   `json:"tracefs_path"`
	Errors       []string `json:"errors"`
}

// Deps abstracts OS-level probes for deterministic cross-platform unit testing.
type Deps struct {
	ProbeBPFSyscall func() error
	ReadFile        func(path string) ([]byte, error)
	IsDir           func(path string) bool
	FileReadable    func(path string) (int64, error)
}

// Evaluate runs all kernel capability checks using the provided Deps.
func Evaluate(deps Deps) Result {
	res := Result{
		Errors: []string{},
	}

	// 1. bpf() syscall (minimal BPF_MAP_CREATE)
	if deps.ProbeBPFSyscall != nil {
		if err := deps.ProbeBPFSyscall(); err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("bpf_syscall: %v", err))
		} else {
			res.BPFSyscall = true
		}
	} else {
		res.Errors = append(res.Errors, "bpf_syscall: probe unavailable on this platform")
	}

	// 2. bpf_jit (/proc/sys/net/core/bpf_jit_enable)
	if deps.ReadFile != nil {
		data, err := deps.ReadFile("/proc/sys/net/core/bpf_jit_enable")
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("bpf_jit: %v", err))
		} else {
			raw := strings.TrimSpace(string(data))
			val, convErr := strconv.Atoi(raw)
			if convErr != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("bpf_jit: unexpected value %q", raw))
			} else if val != 0 {
				res.BPFJIT = true
			} else {
				res.Errors = append(res.Errors, "bpf_jit: disabled (bpf_jit_enable=0)")
			}
		}
	}

	// 3. BTF (/sys/kernel/btf/vmlinux)
	if deps.FileReadable != nil {
		size, err := deps.FileReadable("/sys/kernel/btf/vmlinux")
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("btf: %v", err))
		} else if size <= 0 {
			res.Errors = append(res.Errors, "btf: /sys/kernel/btf/vmlinux is empty")
		} else {
			res.BTF = true
		}
	}

	// 4. tracefs (/sys/kernel/tracing or fallback /sys/kernel/debug/tracing)
	if deps.IsDir != nil {
		for _, candidate := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
			if deps.IsDir(candidate + "/events") {
				res.Tracefs = true
				res.TracefsPath = candidate
				break
			}
		}
		if !res.Tracefs {
			res.Errors = append(res.Errors, "tracefs: neither /sys/kernel/tracing/events nor /sys/kernel/debug/tracing/events is mounted")
		}
	}

	// 5. uprobe_events (/sys/bus/event_source/devices/uprobe/type & tracefs/uprobe_events)
	uprobeOK := false
	if deps.ReadFile != nil {
		if data, err := deps.ReadFile("/sys/bus/event_source/devices/uprobe/type"); err == nil && strings.TrimSpace(string(data)) != "" {
			uprobeOK = true
		}
	}
	if !uprobeOK && res.Tracefs && deps.FileReadable != nil {
		if _, err := deps.FileReadable(res.TracefsPath + "/uprobe_events"); err == nil {
			uprobeOK = true
		}
	}
	if uprobeOK {
		res.UprobeEvents = true
	} else {
		res.Errors = append(res.Errors, "uprobe_events: /sys/bus/event_source/devices/uprobe/type and tracefs uprobe_events unavailable")
	}

	// Core eBPF tracing requires bpf() syscall, BTF (for CO-RE), and tracefs (for tracepoints).
	res.OK = res.BPFSyscall && res.BTF && res.Tracefs
	return res
}
