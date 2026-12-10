//go:build linux

package loader

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/installit/ebpf/internal/cli"
	"github.com/installit/ebpf/internal/events"
)

// agentConfig matches `struct agent_config` in sandbox/ebpf/bpf/installit.c.
type agentConfig struct {
	TargetUID     int32
	RootPID       uint32
	SelfPID       uint32
	SupervisorPID uint32
}

// Run loads CO-RE eBPF programs, attaches tracepoints and TLS uprobes, emits the ready line,
// and streams JSONL events to out until ctx is cancelled (SIGTERM/SIGINT).
func Run(ctx context.Context, cfg cli.Config, out io.Writer, errOut io.Writer) error {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}

	resolvedCfg := cli.ResolveLibraries(cfg)

	if err := rlimit.RemoveMemlock(); err != nil {
		fmt.Fprintf(errOut, "installit-ebpf: warning: failed to remove memlock rlimit: %v\n", err)
	}

	var objs installitObjects
	if err := loadInstallitObjects(&objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return fmt.Errorf("load eBPF objects (verifier): %+v", ve)
		}
		return fmt.Errorf("load eBPF objects: %w", err)
	}
	defer objs.Close()

	// Populate agent configuration before attaching any probes.
	acfg := agentConfig{
		TargetUID:     int32(resolvedCfg.TargetUID),
		RootPID:       uint32(resolvedCfg.RootPID),
		SelfPID:       uint32(os.Getpid()),
		SupervisorPID: uint32(os.Getppid()),
	}
	var zero uint32
	if err := objs.CfgMap.Update(&zero, &acfg, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update cfg_map: %w", err)
	}

	if resolvedCfg.RootPID > 0 {
		rootPID := uint32(resolvedCfg.RootPID)
		one := uint8(1)
		if err := objs.TrackedPids.Update(&rootPID, &one, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("seed tracked_pids with root_pid=%d: %w", rootPID, err)
		}
	}

	var (
		links  []link.Link
		probes []string
	)
	closeLinks := sync.OnceFunc(func() {
		for _, l := range links {
			_ = l.Close()
		}
	})
	defer closeLinks()

	// Attach core & optional tracepoints.
	tpSpecs := []struct {
		group    string
		name     string
		prog     *ebpf.Program
		required bool
	}{
		{"sched", "sched_process_fork", objs.TpSchedProcessFork, true},
		{"sched", "sched_process_exit", objs.TpSchedProcessExit, true},
		{"sched", "sched_process_exec", objs.TpSchedProcessExec, true},
		{"syscalls", "sys_enter_execve", objs.TpSysEnterExecve, true},
		{"syscalls", "sys_exit_execve", objs.TpSysExitExecve, false},
		{"syscalls", "sys_enter_execveat", objs.TpSysEnterExecveat, false},
		{"syscalls", "sys_exit_execveat", objs.TpSysExitExecveat, false},
		{"syscalls", "sys_enter_openat", objs.TpSysEnterOpenat, true},
		{"syscalls", "sys_enter_openat2", objs.TpSysEnterOpenat2, false},
		{"syscalls", "sys_enter_unlinkat", objs.TpSysEnterUnlinkat, false},
		{"syscalls", "sys_enter_renameat2", objs.TpSysEnterRenameat2, false},
		{"syscalls", "sys_enter_renameat", objs.TpSysEnterRenameat, false},
		{"syscalls", "sys_enter_chmod", objs.TpSysEnterChmod, false},
		{"syscalls", "sys_enter_fchmodat", objs.TpSysEnterFchmodat, false},
		{"syscalls", "sys_enter_memfd_create", objs.TpSysEnterMemfdCreate, false},
		{"syscalls", "sys_enter_connect", objs.TpSysEnterConnect, false},
	}

	for _, spec := range tpSpecs {
		if spec.prog == nil {
			continue
		}
		l, err := link.Tracepoint(spec.group, spec.name, spec.prog, nil)
		if err != nil {
			if spec.required {
				return fmt.Errorf("attach required tracepoint %s/%s: %w", spec.group, spec.name, err)
			}
			fmt.Fprintf(errOut, "installit-ebpf: skip optional tracepoint %s/%s: %v\n", spec.group, spec.name, err)
			continue
		}
		links = append(links, l)
		probes = append(probes, "tp:"+spec.name)
	}

	// Attach TLS uprobes (always graceful on missing libraries or symbols).
	attachTLSUprobes(resolvedCfg.LibSSL, "openssl", []uprobeSpec{
		{"SSL_write", objs.UprobeOpensslWrite, false},
		{"SSL_write_ex", objs.UprobeOpensslWriteEx, false},
		{"SSL_read", objs.UprobeOpensslRead, false},
		{"SSL_read", objs.UretprobeOpensslRead, true},
		{"SSL_read_ex", objs.UprobeOpensslReadEx, false},
		{"SSL_read_ex", objs.UretprobeOpensslReadEx, true},
	}, &links, &probes, errOut)

	attachTLSUprobes(resolvedCfg.NodeBin, "node", []uprobeSpec{
		{"SSL_write", objs.UprobeNodeWrite, false},
		{"SSL_write_ex", objs.UprobeNodeWriteEx, false},
		{"SSL_read", objs.UprobeNodeRead, false},
		{"SSL_read", objs.UretprobeNodeRead, true},
		{"SSL_read_ex", objs.UprobeNodeReadEx, false},
		{"SSL_read_ex", objs.UretprobeNodeReadEx, true},
	}, &links, &probes, errOut)

	attachTLSUprobes(resolvedCfg.LibGnuTLS, "gnutls", []uprobeSpec{
		{"gnutls_record_send", objs.UprobeGnutlsSend, false},
		{"gnutls_record_recv", objs.UprobeGnutlsRecv, false},
		{"gnutls_record_recv", objs.UretprobeGnutlsRecv, true},
	}, &links, &probes, errOut)

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return fmt.Errorf("open ringbuf reader: %w", err)
	}
	defer rd.Close()

	writer := bufio.NewWriterSize(out, 64*1024)
	enc := json.NewEncoder(writer)
	enc.SetEscapeHTML(false)

	if probes == nil {
		probes = []string{}
	}
	if err := enc.Encode(events.ReadyEvent{Type: "ready", Probes: probes}); err != nil {
		return fmt.Errorf("emit ready event: %w", err)
	}
	if err := writer.Flush(); err != nil {
		return fmt.Errorf("flush ready event: %w", err)
	}

	// On cancellation (SIGTERM/SIGINT), detach links to stop new events and set a short
	// drain deadline on the ringbuf reader so already-queued events are flushed cleanly.
	go func() {
		<-ctx.Done()
		closeLinks()
		rd.SetDeadline(time.Now().Add(75 * time.Millisecond))
	}()

	dec := events.NewDecoder(nil)

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if ctx.Err() != nil {
				break
			}
			fmt.Fprintf(errOut, "installit-ebpf: ringbuf read error: %v\n", err)
			continue
		}

		ev, err := dec.Decode(rec.RawSample)
		if err != nil {
			fmt.Fprintf(errOut, "installit-ebpf: decode error: %v\n", err)
			continue
		}

		if err := enc.Encode(ev); err != nil {
			return fmt.Errorf("encode event: %w", err)
		}
		if err := writer.Flush(); err != nil {
			return fmt.Errorf("flush event: %w", err)
		}
	}

	_ = writer.Flush()
	return nil
}

type uprobeSpec struct {
	symbol string
	prog   *ebpf.Program
	isRet  bool
}

func attachTLSUprobes(
	binPath string,
	label string,
	specs []uprobeSpec,
	links *[]link.Link,
	probes *[]string,
	errOut io.Writer,
) {
	if binPath == "" {
		return
	}
	info, err := os.Stat(binPath)
	if err != nil || info.IsDir() {
		fmt.Fprintf(errOut, "installit-ebpf: skip %s uprobes (%s unavailable: %v)\n", label, binPath, err)
		return
	}

	ex, err := link.OpenExecutable(binPath)
	if err != nil {
		fmt.Fprintf(errOut, "installit-ebpf: skip %s uprobes (open %s failed: %v)\n", label, binPath, err)
		return
	}

	for _, sp := range specs {
		if sp.prog == nil {
			continue
		}
		var (
			l    link.Link
			kind string
		)
		if sp.isRet {
			kind = "uretprobe"
			l, err = ex.Uretprobe(sp.symbol, sp.prog, nil)
		} else {
			kind = "uprobe"
			l, err = ex.Uprobe(sp.symbol, sp.prog, nil)
		}
		if err != nil {
			fmt.Fprintf(errOut, "installit-ebpf: skip %s %s:%s (%s): %v\n", kind, label, sp.symbol, binPath, err)
			continue
		}
		*links = append(*links, l)
		*probes = append(*probes, fmt.Sprintf("%s:%s:%s", kind, label, sp.symbol))
	}
}
