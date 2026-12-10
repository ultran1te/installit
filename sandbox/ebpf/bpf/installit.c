// SPDX-License-Identifier: Apache-2.0
// CO-RE eBPF tracing & TLS uprobe programs for installit.

#include "vmlinux_min.h"

char __license[] SEC("license") = "Dual MIT/GPL";

// Event types (must match sandbox/ebpf/internal/events/types.go)
#define EVENT_EXEC  1
#define EVENT_FILE  2
#define EVENT_TLS   3
#define EVENT_NET   4
#define EVENT_MEMFD 5

// File operation codes
#define FILE_OP_READ      1
#define FILE_OP_WRITE     2
#define FILE_OP_READWRITE 3
#define FILE_OP_CREATE    4
#define FILE_OP_CHMOD     5
#define FILE_OP_UNLINK    6
#define FILE_OP_RENAME    7

// TLS library identifiers
#define TLS_LIB_OPENSSL 1
#define TLS_LIB_NODE    2
#define TLS_LIB_GNUTLS  3

// TLS directions
#define TLS_DIR_WRITE 1
#define TLS_DIR_READ  2

// Sizing constants
#define MAX_PATH_LEN   256
#define MAX_MEMFD_LEN  128
#define MAX_ARGS       16
#define MAX_ARG_LEN    128
#define MAX_ARGV_BUF   1024
#define MAX_TLS_DATA   4096

// Runtime configuration populated by userspace before attaching probes.
struct agent_config {
    s32 target_uid;     // -1 = disabled; >= 0 = trace this UID
    u32 root_pid;       // 0 = disabled; > 0 = trace descendants in tracked_pids
    u32 self_pid;       // installit-ebpf PID (always excluded)
    u32 supervisor_pid; // parent supervisor PID (excluded unless equal to root_pid)
};

// Common 24-byte header at offset 0 of every ringbuf event.
struct event_header {
    u32 type;
    u32 pid;
    u32 ppid;
    u32 uid;
    u64 ts_ns;
};

struct exec_event {
    struct event_header hdr;
    char binary[MAX_PATH_LEN];
    u32 argc;
    u32 argv_len;
    char argv[MAX_ARGV_BUF];
};

struct file_event {
    struct event_header hdr;
    u8 op;
    u8 pad[3];
    s32 dfd;
    s32 new_dfd;
    u32 mode;
    char path[MAX_PATH_LEN];
    char new_path[MAX_PATH_LEN];
};

struct tls_event {
    struct event_header hdr;
    u8 lib;
    u8 direction;
    u16 pad;
    u32 data_len;
    u8 data[MAX_TLS_DATA];
};

struct net_event {
    struct event_header hdr;
    u16 family;
    u16 port;
    u32 pad;
    u8 addr[16];
};

struct memfd_event {
    struct event_header hdr;
    char name[MAX_MEMFD_LEN];
};

// Stashed execve arguments between sys_enter_execve(at) and sched_process_exec.
struct pending_exec_val {
    char binary[MAX_PATH_LEN];
    u32 argc;
    u32 argv_len;
    char argv[MAX_ARGV_BUF];
};

// Stashed TLS read buffer pointer between uprobe entry and uretprobe exit.
struct tls_read_stash {
    u64 buf_ptr;
    u64 readbytes_ptr; // non-zero for SSL_read_ex
    u8 lib;
    u8 is_ex;
    u8 pad[6];
};

// ---------------------------------------------------------------------------
// BPF Maps
// ---------------------------------------------------------------------------

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct agent_config);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, u32);
    __type(value, u8);
} tracked_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct pending_exec_val);
} exec_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, u64);
    __type(value, struct pending_exec_val);
} pending_exec SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, u64);
    __type(value, struct tls_read_stash);
} tls_read_map SEC(".maps");

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static __always_inline u32 read_ppid(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task)
        return 0;

    struct task_struct *parent = NULL;
    if (bpf_probe_read_kernel(&parent, sizeof(parent),
                              __builtin_preserve_access_index(&task->real_parent)) < 0)
        return 0;
    if (!parent)
        return 0;

    u32 ppid = 0;
    if (bpf_probe_read_kernel(&ppid, sizeof(ppid),
                              __builtin_preserve_access_index(&parent->tgid)) < 0)
        return 0;
    return ppid;
}

static __always_inline bool should_trace(u32 tgid, u32 uid) {
    u32 zero = 0;
    struct agent_config *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!cfg)
        return false;

    if (tgid == cfg->self_pid)
        return false;
    if (cfg->supervisor_pid > 0 && tgid == cfg->supervisor_pid && tgid != cfg->root_pid)
        return false;

    bool uid_en = (cfg->target_uid >= 0);
    bool pid_en = (cfg->root_pid > 0);

    if (!uid_en && !pid_en)
        return true;

    if (pid_en) {
        if (bpf_map_lookup_elem(&tracked_pids, &tgid))
            return true;
        u32 ppid = read_ppid();
        if (ppid > 0 && bpf_map_lookup_elem(&tracked_pids, &ppid)) {
            u8 one = 1;
            bpf_map_update_elem(&tracked_pids, &tgid, &one, BPF_ANY);
            return true;
        }
    }

    if (uid_en && uid == (u32)cfg->target_uid)
        return true;

    return false;
}

static __always_inline void fill_header(struct event_header *hdr, u32 type, u32 tgid, u32 uid) {
    hdr->type = type;
    hdr->pid = tgid;
    hdr->ppid = read_ppid();
    hdr->uid = uid;
    hdr->ts_ns = bpf_ktime_get_ns();
}

static __always_inline u8 classify_open_flags(u64 flags) {
    if (flags & O_CREAT)
        return FILE_OP_CREATE;
    u64 acc = flags & O_ACCMODE;
    if (acc == O_RDWR)
        return FILE_OP_READWRITE;
    if (acc == O_WRONLY || (flags & O_TRUNC))
        return FILE_OP_WRITE;
    return FILE_OP_READ;
}

// ---------------------------------------------------------------------------
// 1. Process Descendant Tracking (sched_process_fork / sched_process_exit)
// ---------------------------------------------------------------------------

SEC("tracepoint/sched/sched_process_fork")
int tp_sched_process_fork(struct trace_event_raw_sched_process_fork *ctx) {
    u32 parent_tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    u32 parent_pid = (u32)ctx->parent_pid;
    u32 child_pid = (u32)ctx->child_pid;

    if (child_pid == 0)
        return 0;

    if (bpf_map_lookup_elem(&tracked_pids, &parent_tgid) ||
        bpf_map_lookup_elem(&tracked_pids, &parent_pid)) {
        u8 one = 1;
        bpf_map_update_elem(&tracked_pids, &child_pid, &one, BPF_ANY);
    }
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int tp_sched_process_exit(struct trace_event_raw_sched_process_exit *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid = (u32)pid_tgid;

    bpf_map_delete_elem(&pending_exec, &pid_tgid);
    bpf_map_delete_elem(&tls_read_map, &pid_tgid);

    if (tgid == tid) {
        bpf_map_delete_elem(&tracked_pids, &tgid);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// 2. Process Exec Tracing (sys_enter_execve(at) + sched_process_exec)
// ---------------------------------------------------------------------------

static __always_inline int stash_exec_args(const char *filename, const char *const *argv_ptr) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 uid = (u32)bpf_get_current_uid_gid();

    if (!should_trace(tgid, uid))
        return 0;

    u32 zero = 0;
    struct pending_exec_val *val = bpf_map_lookup_elem(&exec_scratch, &zero);
    if (!val)
        return 0;

    val->binary[0] = '\0';
    val->argc = 0;
    val->argv_len = 0;

    if (filename) {
        bpf_probe_read_user_str(val->binary, sizeof(val->binary), filename);
    }

    if (argv_ptr) {
        u32 off = 0;
        u32 argc = 0;

        #pragma unroll
        for (int i = 0; i < MAX_ARGS; i++) {
            const char *argp = NULL;
            if (bpf_probe_read_user(&argp, sizeof(argp), &argv_ptr[i]) < 0 || !argp)
                break;

            barrier_var(off);
            if (off > MAX_ARGV_BUF - MAX_ARG_LEN)
                break;

            long n = bpf_probe_read_user_str(&val->argv[off], MAX_ARG_LEN, argp);
            if (n <= 0)
                break;
            if (n > MAX_ARG_LEN)
                n = MAX_ARG_LEN;

            off += (u32)n;
            argc++;
        }

        val->argc = argc;
        val->argv_len = off;
    }

    bpf_map_update_elem(&pending_exec, &pid_tgid, val, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int tp_sys_enter_execve(struct trace_event_raw_sys_enter *ctx) {
    const char *filename = (const char *)ctx->args[0];
    const char *const *argv = (const char *const *)ctx->args[1];
    return stash_exec_args(filename, argv);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int tp_sys_enter_execveat(struct trace_event_raw_sys_enter *ctx) {
    const char *filename = (const char *)ctx->args[1];
    const char *const *argv = (const char *const *)ctx->args[2];
    return stash_exec_args(filename, argv);
}

SEC("tracepoint/syscalls/sys_exit_execve")
int tp_sys_exit_execve(struct trace_event_raw_sys_exit *ctx) {
    if (ctx->ret < 0) {
        u64 pid_tgid = bpf_get_current_pid_tgid();
        bpf_map_delete_elem(&pending_exec, &pid_tgid);
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_execveat")
int tp_sys_exit_execveat(struct trace_event_raw_sys_exit *ctx) {
    if (ctx->ret < 0) {
        u64 pid_tgid = bpf_get_current_pid_tgid();
        bpf_map_delete_elem(&pending_exec, &pid_tgid);
    }
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int tp_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 uid = (u32)bpf_get_current_uid_gid();

    struct pending_exec_val *pending = bpf_map_lookup_elem(&pending_exec, &pid_tgid);
    if (!pending && !should_trace(tgid, uid))
        return 0;

    struct exec_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        if (pending)
            bpf_map_delete_elem(&pending_exec, &pid_tgid);
        return 0;
    }

    fill_header(&ev->hdr, EVENT_EXEC, tgid, uid);

    if (pending) {
        __builtin_memcpy(ev->binary, pending->binary, sizeof(ev->binary));
        if (ev->binary[0] == '\0') {
            bpf_get_current_comm(ev->binary, 16);
        }
        ev->argc = pending->argc;
        ev->argv_len = pending->argv_len;
        if (ev->argv_len > MAX_ARGV_BUF)
            ev->argv_len = MAX_ARGV_BUF;
        __builtin_memcpy(ev->argv, pending->argv, sizeof(ev->argv));
        bpf_map_delete_elem(&pending_exec, &pid_tgid);
    } else {
        __builtin_memset(ev->binary, 0, sizeof(ev->binary));
        bpf_get_current_comm(ev->binary, 16);
        ev->argc = 0;
        ev->argv_len = 0;
        ev->argv[0] = '\0';
    }

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// ---------------------------------------------------------------------------
// 3. Whole-Filesystem Access & Mutation Tracing
// ---------------------------------------------------------------------------

static __always_inline int emit_file_event(
    u8 op,
    s32 dfd,
    const char *path_ptr,
    s32 new_dfd,
    const char *new_path_ptr,
    u32 mode
) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 uid = (u32)bpf_get_current_uid_gid();

    if (!should_trace(tgid, uid))
        return 0;

    struct file_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev)
        return 0;

    fill_header(&ev->hdr, EVENT_FILE, tgid, uid);
    ev->op = op;
    ev->pad[0] = 0;
    ev->pad[1] = 0;
    ev->pad[2] = 0;
    ev->dfd = dfd;
    ev->new_dfd = new_dfd;
    ev->mode = mode;
    ev->path[0] = '\0';
    ev->new_path[0] = '\0';

    if (path_ptr) {
        bpf_probe_read_user_str(ev->path, sizeof(ev->path), path_ptr);
    }
    if (new_path_ptr) {
        bpf_probe_read_user_str(ev->new_path, sizeof(ev->new_path), new_path_ptr);
    }

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tp_sys_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    s32 dfd = (s32)ctx->args[0];
    const char *filename = (const char *)ctx->args[1];
    u64 flags = (u64)ctx->args[2];
    return emit_file_event(classify_open_flags(flags), dfd, filename, AT_FDCWD, NULL, 0);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int tp_sys_enter_openat2(struct trace_event_raw_sys_enter *ctx) {
    s32 dfd = (s32)ctx->args[0];
    const char *filename = (const char *)ctx->args[1];
    const struct open_how *how_ptr = (const struct open_how *)ctx->args[2];

    u64 flags = 0;
    if (how_ptr) {
        bpf_probe_read_user(&flags, sizeof(flags), &how_ptr->flags);
    }
    return emit_file_event(classify_open_flags(flags), dfd, filename, AT_FDCWD, NULL, 0);
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int tp_sys_enter_unlinkat(struct trace_event_raw_sys_enter *ctx) {
    s32 dfd = (s32)ctx->args[0];
    const char *pathname = (const char *)ctx->args[1];
    return emit_file_event(FILE_OP_UNLINK, dfd, pathname, AT_FDCWD, NULL, 0);
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int tp_sys_enter_renameat2(struct trace_event_raw_sys_enter *ctx) {
    s32 olddfd = (s32)ctx->args[0];
    const char *oldname = (const char *)ctx->args[1];
    s32 newdfd = (s32)ctx->args[2];
    const char *newname = (const char *)ctx->args[3];
    return emit_file_event(FILE_OP_RENAME, olddfd, oldname, newdfd, newname, 0);
}

SEC("tracepoint/syscalls/sys_enter_renameat")
int tp_sys_enter_renameat(struct trace_event_raw_sys_enter *ctx) {
    s32 olddfd = (s32)ctx->args[0];
    const char *oldname = (const char *)ctx->args[1];
    s32 newdfd = (s32)ctx->args[2];
    const char *newname = (const char *)ctx->args[3];
    return emit_file_event(FILE_OP_RENAME, olddfd, oldname, newdfd, newname, 0);
}

SEC("tracepoint/syscalls/sys_enter_chmod")
int tp_sys_enter_chmod(struct trace_event_raw_sys_enter *ctx) {
    const char *filename = (const char *)ctx->args[0];
    u32 mode = (u32)(u16)ctx->args[1];
    return emit_file_event(FILE_OP_CHMOD, AT_FDCWD, filename, AT_FDCWD, NULL, mode);
}

SEC("tracepoint/syscalls/sys_enter_fchmodat")
int tp_sys_enter_fchmodat(struct trace_event_raw_sys_enter *ctx) {
    s32 dfd = (s32)ctx->args[0];
    const char *filename = (const char *)ctx->args[1];
    u32 mode = (u32)(u16)ctx->args[2];
    return emit_file_event(FILE_OP_CHMOD, dfd, filename, AT_FDCWD, NULL, mode);
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int tp_sys_enter_memfd_create(struct trace_event_raw_sys_enter *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 uid = (u32)bpf_get_current_uid_gid();

    if (!should_trace(tgid, uid))
        return 0;

    const char *uname = (const char *)ctx->args[0];

    struct memfd_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev)
        return 0;

    fill_header(&ev->hdr, EVENT_MEMFD, tgid, uid);
    ev->name[0] = '\0';
    if (uname) {
        bpf_probe_read_user_str(ev->name, sizeof(ev->name), uname);
    }

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// ---------------------------------------------------------------------------
// 4. Outbound TCP/UDP Connect Tracing (sys_enter_connect)
// ---------------------------------------------------------------------------

SEC("tracepoint/syscalls/sys_enter_connect")
int tp_sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 uid = (u32)bpf_get_current_uid_gid();

    if (!should_trace(tgid, uid))
        return 0;

    const void *uaddr = (const void *)ctx->args[1];
    u64 addrlen = (u64)ctx->args[2];
    if (!uaddr || addrlen < 2)
        return 0;

    u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), uaddr) < 0)
        return 0;

    if (family != AF_INET && family != AF_INET6)
        return 0;

    if (family == AF_INET && addrlen < sizeof(struct sockaddr_in_min))
        return 0;
    if (family == AF_INET6 && addrlen < sizeof(struct sockaddr_in6_min))
        return 0;

    struct net_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev)
        return 0;

    fill_header(&ev->hdr, EVENT_NET, tgid, uid);
    ev->family = family;
    ev->port = 0;
    ev->pad = 0;
    __builtin_memset(ev->addr, 0, sizeof(ev->addr));

    if (family == AF_INET) {
        struct sockaddr_in_min sin = {};
        if (bpf_probe_read_user(&sin, sizeof(sin), uaddr) < 0) {
            bpf_ringbuf_discard(ev, 0);
            return 0;
        }
        ev->port = bpf_ntohs(sin.sin_port);
        __builtin_memcpy(ev->addr, sin.sin_addr, 4);
    } else {
        struct sockaddr_in6_min sin6 = {};
        if (bpf_probe_read_user(&sin6, sizeof(sin6), uaddr) < 0) {
            bpf_ringbuf_discard(ev, 0);
            return 0;
        }
        ev->port = bpf_ntohs(sin6.sin6_port);
        __builtin_memcpy(ev->addr, sin6.sin6_addr, 16);
    }

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// ---------------------------------------------------------------------------
// 5. TLS Plaintext Uprobes (OpenSSL, Node static OpenSSL, GnuTLS)
// ---------------------------------------------------------------------------

static __always_inline int emit_tls_payload(u8 lib, u8 direction, const void *buf, u64 raw_len) {
    if (!buf || raw_len == 0)
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 uid = (u32)bpf_get_current_uid_gid();

    if (!should_trace(tgid, uid))
        return 0;

    u32 copy_len = raw_len > MAX_TLS_DATA ? MAX_TLS_DATA : (u32)raw_len;
    barrier_var(copy_len);
    if (copy_len == 0 || copy_len > MAX_TLS_DATA)
        return 0;

    struct tls_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev)
        return 0;

    fill_header(&ev->hdr, EVENT_TLS, tgid, uid);
    ev->lib = lib;
    ev->direction = direction;
    ev->pad = 0;
    ev->data_len = copy_len;

    if (bpf_probe_read_user(ev->data, copy_len, buf) < 0) {
        bpf_ringbuf_discard(ev, 0);
        return 0;
    }

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

static __always_inline int handle_tls_write(struct pt_regs *ctx, u8 lib) {
    const void *buf = (const void *)PT_REGS_PARM2(ctx);
    // SSL_write takes `int num` (32-bit signed); narrow before checking <= 0
    // because upper 32 bits of the argument register are unspecified in ABI.
    s32 num = (s32)PT_REGS_PARM3(ctx);
    if (num <= 0)
        return 0;
    return emit_tls_payload(lib, TLS_DIR_WRITE, buf, (u64)(u32)num);
}

static __always_inline int handle_tls_write_ex(struct pt_regs *ctx, u8 lib) {
    const void *buf = (const void *)PT_REGS_PARM2(ctx);
    u64 num = (u64)PT_REGS_PARM3(ctx);
    if (num == 0)
        return 0;
    return emit_tls_payload(lib, TLS_DIR_WRITE, buf, num);
}

static __always_inline int handle_tls_read_enter(struct pt_regs *ctx, u8 lib, u8 is_ex) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 uid = (u32)bpf_get_current_uid_gid();

    if (!should_trace(tgid, uid))
        return 0;

    struct tls_read_stash stash = {};
    stash.buf_ptr = (u64)PT_REGS_PARM2(ctx);
    stash.readbytes_ptr = is_ex ? (u64)PT_REGS_PARM4(ctx) : 0;
    stash.lib = lib;
    stash.is_ex = is_ex;

    if (stash.buf_ptr == 0)
        return 0;

    bpf_map_update_elem(&tls_read_map, &pid_tgid, &stash, BPF_ANY);
    return 0;
}

static __always_inline int handle_tls_read_exit(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct tls_read_stash *stash = bpf_map_lookup_elem(&tls_read_map, &pid_tgid);
    if (!stash)
        return 0;

    u64 buf_ptr = stash->buf_ptr;
    u64 readbytes_ptr = stash->readbytes_ptr;
    u8 lib = stash->lib;
    u8 is_ex = stash->is_ex;
    bpf_map_delete_elem(&tls_read_map, &pid_tgid);

    u64 nbytes = 0;

    if (is_ex) {
        // int SSL_read_ex returns 1 on success and stores byte count in *readbytes.
        s32 ret = (s32)PT_REGS_RC(ctx);
        if (ret != 1 || readbytes_ptr == 0)
            return 0;
        if (bpf_probe_read_user(&nbytes, sizeof(nbytes), (const void *)readbytes_ptr) < 0)
            return 0;
    } else if (lib == TLS_LIB_GNUTLS) {
        // ssize_t gnutls_record_recv returns 64-bit signed byte count on success.
        s64 ret = (s64)PT_REGS_RC(ctx);
        if (ret <= 0)
            return 0;
        nbytes = (u64)ret;
    } else {
        // int SSL_read returns 32-bit signed byte count (-1 is zero-extended in rax/x0).
        s32 ret = (s32)PT_REGS_RC(ctx);
        if (ret <= 0)
            return 0;
        nbytes = (u64)(u32)ret;
    }

    return emit_tls_payload(lib, TLS_DIR_READ, (const void *)buf_ptr, nbytes);
}

// OpenSSL (libssl.so*) uprobes
SEC("uprobe/openssl_ssl_write")
int uprobe_openssl_write(struct pt_regs *ctx) {
    return handle_tls_write(ctx, TLS_LIB_OPENSSL);
}

SEC("uprobe/openssl_ssl_write_ex")
int uprobe_openssl_write_ex(struct pt_regs *ctx) {
    return handle_tls_write_ex(ctx, TLS_LIB_OPENSSL);
}

SEC("uprobe/openssl_ssl_read")
int uprobe_openssl_read(struct pt_regs *ctx) {
    return handle_tls_read_enter(ctx, TLS_LIB_OPENSSL, 0);
}

SEC("uretprobe/openssl_ssl_read")
int uretprobe_openssl_read(struct pt_regs *ctx) {
    return handle_tls_read_exit(ctx);
}

SEC("uprobe/openssl_ssl_read_ex")
int uprobe_openssl_read_ex(struct pt_regs *ctx) {
    return handle_tls_read_enter(ctx, TLS_LIB_OPENSSL, 1);
}

SEC("uretprobe/openssl_ssl_read_ex")
int uretprobe_openssl_read_ex(struct pt_regs *ctx) {
    return handle_tls_read_exit(ctx);
}

// Node.js statically linked OpenSSL uprobes
SEC("uprobe/node_ssl_write")
int uprobe_node_write(struct pt_regs *ctx) {
    return handle_tls_write(ctx, TLS_LIB_NODE);
}

SEC("uprobe/node_ssl_write_ex")
int uprobe_node_write_ex(struct pt_regs *ctx) {
    return handle_tls_write_ex(ctx, TLS_LIB_NODE);
}

SEC("uprobe/node_ssl_read")
int uprobe_node_read(struct pt_regs *ctx) {
    return handle_tls_read_enter(ctx, TLS_LIB_NODE, 0);
}

SEC("uretprobe/node_ssl_read")
int uretprobe_node_read(struct pt_regs *ctx) {
    return handle_tls_read_exit(ctx);
}

SEC("uprobe/node_ssl_read_ex")
int uprobe_node_read_ex(struct pt_regs *ctx) {
    return handle_tls_read_enter(ctx, TLS_LIB_NODE, 1);
}

SEC("uretprobe/node_ssl_read_ex")
int uretprobe_node_read_ex(struct pt_regs *ctx) {
    return handle_tls_read_exit(ctx);
}

// GnuTLS (libgnutls.so*) uprobes
SEC("uprobe/gnutls_record_send")
int uprobe_gnutls_send(struct pt_regs *ctx) {
    return handle_tls_write_ex(ctx, TLS_LIB_GNUTLS);
}

SEC("uprobe/gnutls_record_recv")
int uprobe_gnutls_recv(struct pt_regs *ctx) {
    return handle_tls_read_enter(ctx, TLS_LIB_GNUTLS, 0);
}

SEC("uretprobe/gnutls_record_recv")
int uretprobe_gnutls_recv(struct pt_regs *ctx) {
    return handle_tls_read_exit(ctx);
}
