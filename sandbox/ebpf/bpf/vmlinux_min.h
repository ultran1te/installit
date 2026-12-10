// Minimal self-contained CO-RE types, BPF helpers, and target pt_regs macros.
// Allows compiling sandbox/ebpf/bpf/installit.c with `clang -O2 -g -target bpf`
// on Ubuntu 24.04 (amd64 and arm64) without external kernel headers.

#ifndef __INSTALLIT_VMLINUX_MIN_H__
#define __INSTALLIT_VMLINUX_MIN_H__

typedef unsigned char __u8;
typedef signed char __s8;
typedef unsigned short __u16;
typedef signed short __s16;
typedef unsigned int __u32;
typedef signed int __s32;
typedef unsigned long long __u64;
typedef signed long long __s64;

typedef __u8 u8;
typedef __s8 s8;
typedef __u16 u16;
typedef __s16 s16;
typedef __u32 u32;
typedef __s32 s32;
typedef __u64 u64;
typedef __s64 s64;

typedef __u16 __be16;
typedef __u32 __be32;

typedef _Bool bool;
#define true 1
#define false 0
#ifndef NULL
#define NULL ((void *)0)
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

// Compiler barrier to preserve verifier scalar range checks.
#define barrier_var(var) asm volatile("" : "+r"(var))

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_ntohs(x) __builtin_bswap16(x)
#else
#define bpf_ntohs(x) (x)
#endif

// BPF map types (linux/bpf.h)
enum bpf_map_type {
    BPF_MAP_TYPE_UNSPEC = 0,
    BPF_MAP_TYPE_HASH = 1,
    BPF_MAP_TYPE_ARRAY = 2,
    BPF_MAP_TYPE_PERCPU_ARRAY = 6,
    BPF_MAP_TYPE_RINGBUF = 27,
};

// BPF map update flags
#define BPF_ANY 0

// Socket address families
#define AF_INET  2
#define AF_INET6 10

// File open flags (identical on x86_64 and arm64)
#define O_ACCMODE 00000003
#define O_RDONLY  00000000
#define O_WRONLY  00000001
#define O_RDWR    00000002
#define O_CREAT   00000100
#define O_TRUNC   00001000
#define AT_FDCWD  (-100)

// Minimal CO-RE kernel task_struct for reading real_parent->tgid across kernel versions.
struct task_struct {
    int pid;
    int tgid;
    struct task_struct *real_parent;
} __attribute__((preserve_access_index));

// Standard Linux tracepoint contexts (stable 64-bit ABI).
struct trace_entry {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
};

struct trace_event_raw_sys_enter {
    struct trace_entry ent;
    long id;
    unsigned long args[6];
};

struct trace_event_raw_sys_exit {
    struct trace_entry ent;
    long id;
    long ret;
};

struct trace_event_raw_sched_process_fork {
    struct trace_entry ent;
    char parent_comm[16];
    s32 parent_pid;
    s32 parent_prio;
    char child_comm[16];
    s32 child_pid;
    s32 child_prio;
};

struct trace_event_raw_sched_process_exec {
    struct trace_entry ent;
    u32 __data_loc_filename;
    s32 pid;
    s32 old_pid;
};

struct trace_event_raw_sched_process_exit {
    struct trace_entry ent;
    char comm[16];
    s32 pid;
    s32 prio;
};

// Userspace openat2 open_how (linux/openat2.h)
struct open_how {
    u64 flags;
    u64 mode;
    u64 resolve;
};

// Userspace sockaddr structs
struct sockaddr_in_min {
    u16 sin_family;
    __be16 sin_port;
    u8 sin_addr[4];
    u8 sin_zero[8];
};

struct sockaddr_in6_min {
    u16 sin6_family;
    __be16 sin6_port;
    u32 sin6_flowinfo;
    u8 sin6_addr[16];
    u32 sin6_scope_id;
};

// Architecture-specific pt_regs for uprobes / uretprobes.
#if defined(__TARGET_ARCH_x86)
struct pt_regs {
    unsigned long r15;
    unsigned long r14;
    unsigned long r13;
    unsigned long r12;
    unsigned long bp;
    unsigned long bx;
    unsigned long r11;
    unsigned long r10;
    unsigned long r9;
    unsigned long r8;
    unsigned long ax;
    unsigned long cx;
    unsigned long dx;
    unsigned long si;
    unsigned long di;
    unsigned long orig_ax;
    unsigned long ip;
    unsigned long cs;
    unsigned long flags;
    unsigned long sp;
    unsigned long ss;
};

#define PT_REGS_PARM1(x) ((x)->di)
#define PT_REGS_PARM2(x) ((x)->si)
#define PT_REGS_PARM3(x) ((x)->dx)
#define PT_REGS_PARM4(x) ((x)->cx)
#define PT_REGS_PARM5(x) ((x)->r8)
#define PT_REGS_RC(x)    ((x)->ax)

#elif defined(__TARGET_ARCH_arm64)
struct user_pt_regs {
    u64 regs[31];
    u64 sp;
    u64 pc;
    u64 pstate;
};

struct pt_regs {
    struct user_pt_regs user_regs;
    u64 orig_x0;
    u64 syscallno;
    u64 orig_addr_limit;
    u64 pmr_save;
    u64 stackframe[2];
    u64 lockdep_hardirqs;
    u64 exit_rcu;
};

#define PT_REGS_PARM1(x) ((x)->user_regs.regs[0])
#define PT_REGS_PARM2(x) ((x)->user_regs.regs[1])
#define PT_REGS_PARM3(x) ((x)->user_regs.regs[2])
#define PT_REGS_PARM4(x) ((x)->user_regs.regs[3])
#define PT_REGS_PARM5(x) ((x)->user_regs.regs[4])
#define PT_REGS_RC(x)    ((x)->user_regs.regs[0])

#else
#error "Unsupported target architecture: define __TARGET_ARCH_x86 or __TARGET_ARCH_arm64"
#endif

// BPF helper declarations (linux/bpf.h helper IDs)
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, u32 size_of_buf) = (void *)16;
static u64 (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_user)(void *dst, u32 size, const void *unsafe_ptr) = (void *)112;
static long (*bpf_probe_read_kernel)(void *dst, u32 size, const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_user_str)(void *dst, u32 size, const void *unsafe_ptr) = (void *)114;
static long (*bpf_probe_read_kernel_str)(void *dst, u32 size, const void *unsafe_ptr) = (void *)115;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, u64 size, u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, u64 flags) = (void *)132;
static void (*bpf_ringbuf_discard)(void *data, u64 flags) = (void *)133;

#endif // __INSTALLIT_VMLINUX_MIN_H__
