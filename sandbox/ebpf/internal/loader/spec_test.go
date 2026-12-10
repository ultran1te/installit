package loader

import (
	"testing"

	"github.com/cilium/ebpf"
)

func TestLoadEmbeddedBPFCollectionSpec(t *testing.T) {
	spec, err := loadInstallit()
	if err != nil {
		t.Fatalf("loadInstallit() failed to parse embedded BPF ELF/BTF: %v", err)
	}

	// Verify all required BPF maps exist with expected types.
	expectedMaps := map[string]ebpf.MapType{
		"cfg_map":      ebpf.Array,
		"tracked_pids": ebpf.Hash,
		"events":       ebpf.RingBuf,
		"exec_scratch": ebpf.PerCPUArray,
		"pending_exec": ebpf.Hash,
		"tls_read_map": ebpf.Hash,
	}
	for name, wantType := range expectedMaps {
		m, ok := spec.Maps[name]
		if !ok {
			t.Fatalf("missing expected BPF map %q", name)
		}
		if m.Type != wantType {
			t.Errorf("map %q: got type %v, want %v", name, m.Type, wantType)
		}
	}

	if got := spec.Maps["cfg_map"].ValueSize; got != 16 {
		t.Errorf("cfg_map value size = %d, want 16", got)
	}

	// Verify all expected BPF programs exist.
	expectedProgs := []string{
		"tp_sched_process_fork",
		"tp_sched_process_exit",
		"tp_sched_process_exec",
		"tp_sys_enter_execve",
		"tp_sys_enter_execveat",
		"tp_sys_exit_execve",
		"tp_sys_exit_execveat",
		"tp_sys_enter_openat",
		"tp_sys_enter_openat2",
		"tp_sys_enter_unlinkat",
		"tp_sys_enter_renameat2",
		"tp_sys_enter_renameat",
		"tp_sys_enter_chmod",
		"tp_sys_enter_fchmodat",
		"tp_sys_enter_memfd_create",
		"tp_sys_enter_connect",
		"uprobe_openssl_write",
		"uprobe_openssl_write_ex",
		"uprobe_openssl_read",
		"uretprobe_openssl_read",
		"uprobe_openssl_read_ex",
		"uretprobe_openssl_read_ex",
		"uprobe_node_write",
		"uprobe_node_write_ex",
		"uprobe_node_read",
		"uretprobe_node_read",
		"uprobe_node_read_ex",
		"uretprobe_node_read_ex",
		"uprobe_gnutls_send",
		"uprobe_gnutls_recv",
		"uretprobe_gnutls_recv",
	}
	for _, name := range expectedProgs {
		p, ok := spec.Programs[name]
		if !ok {
			t.Fatalf("missing expected BPF program %q", name)
		}
		if len(p.Instructions) == 0 {
			t.Errorf("BPF program %q has zero instructions", name)
		}
	}
}
