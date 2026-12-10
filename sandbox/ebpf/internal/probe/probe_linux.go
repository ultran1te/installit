//go:build linux

package probe

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// bpfMapCreateAttr is the minimal prefix of union bpf_attr for BPF_MAP_CREATE.
type bpfMapCreateAttr struct {
	mapType    uint32
	keySize    uint32
	valueSize  uint32
	maxEntries uint32
	mapFlags   uint32
}

// Run probes the live Linux kernel for eBPF, JIT, BTF, uprobe_events, and tracefs support.
func Run() Result {
	return Evaluate(Deps{
		ProbeBPFSyscall: probeBPFSyscallLinux,
		ReadFile:        os.ReadFile,
		IsDir: func(path string) bool {
			info, err := os.Stat(path)
			return err == nil && info.IsDir()
		},
		FileReadable: func(path string) (int64, error) {
			f, err := os.Open(path)
			if err != nil {
				return 0, err
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil {
				return 0, err
			}
			return info.Size(), nil
		},
	})
}

func probeBPFSyscallLinux() error {
	attr := bpfMapCreateAttr{
		mapType:    2, // BPF_MAP_TYPE_ARRAY
		keySize:    4,
		valueSize:  4,
		maxEntries: 1,
	}
	fd, _, errno := unix.Syscall(
		unix.SYS_BPF,
		0, // BPF_MAP_CREATE
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
	)
	if errno != 0 {
		if errno == syscall.EPERM {
			return fmt.Errorf("permission denied (EPERM)")
		}
		if errno == syscall.ENOSYS {
			return fmt.Errorf("not supported by kernel (ENOSYS)")
		}
		return errno
	}
	_ = unix.Close(int(fd))
	return nil
}
