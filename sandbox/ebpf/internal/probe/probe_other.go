//go:build !linux

package probe

import "errors"

// Run returns a clear non-Linux probe result so the binary and tests build cleanly on macOS.
func Run() Result {
	return Result{
		OK:           false,
		BPFSyscall:   false,
		BPFJIT:       false,
		BTF:          false,
		UprobeEvents: false,
		Tracefs:      false,
		TracefsPath:  "",
		Errors:       []string{errors.New("eBPF kernel probes require Linux").Error()},
	}
}
