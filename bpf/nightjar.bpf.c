// SPDX-License-Identifier: GPL-2.0
// nightjar kernel side: emit security-relevant events to a ring buffer.
//
// Only the struct fields that are read are declared below. preserve_access_index makes
// every access a CO-RE relocation, so libbpf resolves the real offsets from the running
// kernel's BTF at load time and one object runs on many kernel versions.

#include "vmlinux_min.h"

#define TASK_COMM_LEN 16
#define PATH_LEN 256
#define ARGS_LEN 512
#define AF_INET 2
#define AF_INET6 10

enum event_type {
    EV_EXEC = 1,
    EV_CONNECT = 2,
    EV_CREDS = 3,
    EV_MODULE = 4,
    EV_PTRACE = 5,
    EV_MEMFD = 6,
    EV_BPF = 7,
};

struct event {
    __u32 type;
    __u32 pid;  // thread group id (process id)
    __u32 tid;
    __u32 ppid;
    __u32 uid;
    __u32 euid;
    __u64 cgroup_id;
    __u64 ts_ns;
    char comm[TASK_COMM_LEN];
    // Payloads. A union would save space; flat fields keep the Go side simple.
    char path[PATH_LEN];  // exec filename, memfd name
    char args[ARGS_LEN];  // exec argv, NUL separated
    __u32 args_len;
    __u16 family;
    __u16 dport;
    __u8 daddr[16];
    __u32 old_uid, old_euid, old_suid;
    __u32 new_uid, new_euid;
    __s64 request;        // ptrace request, bpf cmd
    __u32 target_pid;     // ptrace target
    __u32 _pad;
};

// Keeps struct event in BTF so bpf2go can generate the matching Go type.
const struct event *unused_event __attribute__((unused));

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

// Threads currently inside begin_new_exec(): commit_creds() there is the normal exec path.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u8);
} in_exec SEC(".maps");

// The sensor's own tgid, set from userspace, so it never reports itself.
const volatile __u32 self_tgid = 0;

char LICENSE[] SEC("license") = "GPL";

static __always_inline struct event *start(__u32 type) {
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = id >> 32;
    if (tgid == self_tgid)
        return 0;
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    __u64 ugid = bpf_get_current_uid_gid();
    e->type = type;
    e->pid = tgid;
    e->tid = (__u32)id;
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid = (__u32)ugid;
    e->euid = BPF_CORE_READ(task, cred, euid.val);
    e->cgroup_id = bpf_get_current_cgroup_id();
    e->ts_ns = bpf_ktime_get_boot_ns();
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    return e;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm) {
    struct event *e = start(EV_EXEC);
    if (!e)
        return 0;
    bpf_probe_read_kernel_str(e->path, sizeof(e->path), BPF_CORE_READ(bprm, filename));
    struct mm_struct *mm = BPF_CORE_READ(p, mm);
    unsigned long start_arg = BPF_CORE_READ(mm, arg_start);
    unsigned long end_arg = BPF_CORE_READ(mm, arg_end);
    __u32 len = end_arg - start_arg;
    if (len > ARGS_LEN)
        len = ARGS_LEN;
    if (bpf_probe_read_user(e->args, len & (ARGS_LEN - 1), (void *)start_arg) == 0)
        e->args_len = len & (ARGS_LEN - 1);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("fentry/tcp_connect")
int BPF_PROG(on_connect, struct sock *sk) {
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET && family != AF_INET6)
        return 0;
    struct event *e = start(EV_CONNECT);
    if (!e)
        return 0;
    e->family = family;
    e->dport = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (family == AF_INET) {
        __u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        __builtin_memcpy(e->daddr, &daddr, 4);
    } else {
        BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("fentry/begin_new_exec")
int BPF_PROG(exec_enter, struct linux_binprm *bprm) {
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    __u8 one = 1;
    bpf_map_update_elem(&in_exec, &tid, &one, BPF_ANY);
    return 0;
}

SEC("fexit/begin_new_exec")
int BPF_PROG(exec_exit, struct linux_binprm *bprm, int ret) {
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&in_exec, &tid);
    return 0;
}

// Kernel exploits typically end in commit_creds(prepare_kernel_cred(0)): the effective
// uid becomes 0 without an exec of a setuid binary. Report any non-root to root change
// that happens outside begin_new_exec().
SEC("fentry/commit_creds")
int BPF_PROG(on_commit_creds, struct cred *new) {
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    if (bpf_map_lookup_elem(&in_exec, &tid))
        return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    __u32 old_euid = BPF_CORE_READ(task, cred, euid.val);
    __u32 new_euid = BPF_CORE_READ(new, euid.val);
    if (old_euid == 0 || new_euid != 0)
        return 0;
    struct event *e = start(EV_CREDS);
    if (!e)
        return 0;
    e->old_uid = BPF_CORE_READ(task, cred, uid.val);
    e->old_euid = old_euid;
    e->old_suid = BPF_CORE_READ(task, cred, suid.val);
    e->new_uid = BPF_CORE_READ(new, uid.val);
    e->new_euid = new_euid;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// Syscall tracepoints share this layout: common header, syscall nr, then args.
struct syscall_enter {
    __u64 common;
    long nr;
    unsigned long args[6];
};

// Module loading is watched from the generic sys_enter raw tracepoint, not from the
// per-syscall sys_enter_{f,}init_module tracepoints: on some kernels (seen on the Azure
// 7.0 kernel that GitHub runners use) the per-syscall events reach ftrace but never run
// attached BPF programs, while sys_enter always does. Falco and Tetragon hook here too.
// The filter is the first instruction, so the cost on every other syscall is a compare.
#define NR_INIT_MODULE 175   // x86-64
#define NR_FINIT_MODULE 313  // x86-64
#define PT_REGS_DI 14        // first syscall argument in the x86-64 struct pt_regs

SEC("tp_btf/sys_enter")
int BPF_PROG(on_sys_enter, struct pt_regs *regs, long id) {
    if (id != NR_FINIT_MODULE && id != NR_INIT_MODULE)
        return 0;
    struct event *e = start(EV_MODULE);
    if (!e)
        return 0;
    e->request = -1;
    if (id == NR_FINIT_MODULE) {
        unsigned long fd = 0;
        bpf_probe_read_kernel(&fd, sizeof(fd), &regs->regs[PT_REGS_DI]);
        e->request = (long)fd;
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

#define PTRACE_TRACEME 0
#define PTRACE_POKETEXT 4
#define PTRACE_POKEDATA 5
#define PTRACE_ATTACH 16
#define PTRACE_SEIZE 0x4206

SEC("tracepoint/syscalls/sys_enter_ptrace")
int on_ptrace(struct syscall_enter *ctx) {
    long request = (long)ctx->args[0];
    if (request != PTRACE_TRACEME && request != PTRACE_ATTACH && request != PTRACE_SEIZE &&
        request != PTRACE_POKETEXT && request != PTRACE_POKEDATA)
        return 0;
    struct event *e = start(EV_PTRACE);
    if (!e)
        return 0;
    e->request = request;
    e->target_pid = (__u32)ctx->args[1];
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int on_memfd(struct syscall_enter *ctx) {
    struct event *e = start(EV_MEMFD);
    if (!e)
        return 0;
    bpf_probe_read_user_str(e->path, sizeof(e->path), (void *)ctx->args[0]);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

#define BPF_PROG_LOAD 5

SEC("tracepoint/syscalls/sys_enter_bpf")
int on_bpf(struct syscall_enter *ctx) {
    if ((long)ctx->args[0] != BPF_PROG_LOAD)
        return 0;
    struct event *e = start(EV_BPF);
    if (!e)
        return 0;
    e->request = BPF_PROG_LOAD;
    bpf_ringbuf_submit(e, 0);
    return 0;
}
