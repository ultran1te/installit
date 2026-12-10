package events

import (
	"fmt"
	"os"
	"path"
	"strings"
	"sync"
)

const atFDCWD int32 = -100

// ProcFS abstracts /proc symlink reads for deterministic unit testing.
type ProcFS interface {
	Readlink(name string) (string, error)
}

type osProcFS struct{}

func (osProcFS) Readlink(name string) (string, error) {
	return os.Readlink(name)
}

// PathResolver normalizes raw syscall paths and resolves relative paths via /proc/<pid>/cwd or /proc/<pid>/fd/<dfd>.
type PathResolver struct {
	proc     ProcFS
	mu       sync.RWMutex
	cwdCache map[uint32]string
}

// NewPathResolver creates a PathResolver backed by the given ProcFS (or real /proc if nil).
func NewPathResolver(proc ProcFS) *PathResolver {
	if proc == nil {
		proc = osProcFS{}
	}
	return &PathResolver{
		proc:     proc,
		cwdCache: make(map[uint32]string),
	}
}

// LookupCwd returns the current working directory of pid if readable from /proc/<pid>/cwd,
// updating the per-PID cache for subsequent relative path resolutions.
func (r *PathResolver) LookupCwd(pid uint32) string {
	if pid == 0 {
		return ""
	}
	if target, err := r.proc.Readlink(fmt.Sprintf("/proc/%d/cwd", pid)); err == nil && target != "" {
		clean := NormalizePath(target)
		r.setCachedCwd(pid, clean)
		return clean
	}
	return r.getCachedCwd(pid)
}

// Resolve normalizes rawPath and resolves relative paths against dirfd or /proc/<pid>/cwd.
func (r *PathResolver) Resolve(pid uint32, dfd int32, rawPath string) string {
	cleaned := strings.TrimSpace(rawPath)
	if cleaned == "" {
		return ""
	}
	if strings.HasPrefix(cleaned, "/") {
		return NormalizePath(cleaned)
	}

	var base string
	if dfd >= 0 && pid > 0 {
		if target, err := r.proc.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, dfd)); err == nil && strings.HasPrefix(target, "/") {
			base = target
		}
	}
	if base == "" && (dfd == atFDCWD || dfd < 0 || base == "") && pid > 0 {
		base = r.LookupCwd(pid)
	}

	if base != "" {
		return NormalizePath(path.Join(base, cleaned))
	}
	return NormalizePath(cleaned)
}

// NormalizePath cleans redundant slashes, dot segments, and trailing "(deleted)" markers from /proc links.
func NormalizePath(p string) string {
	if p == "" {
		return ""
	}
	p = strings.TrimSuffix(p, " (deleted)")
	// Convert any stray backslashes? No, Linux filenames can theoretically contain them,
	// so only apply POSIX path.Clean.
	cleaned := path.Clean(p)
	if cleaned == "." {
		return "."
	}
	return cleaned
}

func (r *PathResolver) getCachedCwd(pid uint32) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cwdCache[pid]
}

func (r *PathResolver) setCachedCwd(pid uint32, cwd string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Cap cache size to avoid unbounded memory growth on long-lived runs.
	if len(r.cwdCache) > 4096 {
		r.cwdCache = make(map[uint32]string)
	}
	r.cwdCache[pid] = cwd
}
