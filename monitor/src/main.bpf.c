#define BPF_NO_GLOBAL_DATA

// #include "vmlinux.h"
// #include <bpf/bpf_helpers.h>
#include <linux/types.h>
#include <linux/stddef.h>
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "defs.h"

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

struct trace_entry {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
};

struct sock_common {
    union {
        struct {
            __be32 skc_daddr;
            __be32 skc_rcv_saddr;
        };
    };
    unsigned short skc_family;
    volatile unsigned char skc_state;
};

struct sock {
    struct sock_common __sk_common;
    unsigned short sk_type;
    /* We only define what we need to access */
};

#define SOCK_STREAM 1
#define SOCK_DGRAM  2

typedef __u16 __kernel_sa_family_t;

struct sockaddr {
    __kernel_sa_family_t sa_family;
    char sa_data[14];
};
struct trace_event_raw_task_newtask {
    struct trace_entry ent;
    char comm[16];
    pid_t pid;
    pid_t ppid;
    unsigned int clone_flags;
};



/* Typdef u32 if not found in linux/types.h */
typedef unsigned int u32;

#include "defs.h"

// Can't find em? Define em
#define AF_INET 2
#define CS_CLONE_THREAD 0x00010000
#ifndef BPF_MAP_TYPE_RINGBUF
#define BPF_MAP_TYPE_RINGBUF 27
#endif

// WARNING: Setting this to 0 will produce massive output!
const pid_t pid_filter = 0;

// Define a ringbuffer holding the actual event data
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

// Define a map for ignored PIDs
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 128);
    __type(key, pid_t);      // PID
    __type(value, uint8_t);  // Dummy value
} ignored_pids SEC(".maps");

// Sensitive paths trie
// struct path_key {
//     __u32 prefixlen;      // Depth of the match in bits
//     char path[256];       // The string path
// };

// struct {
//     __uint(type, BPF_MAP_TYPE_LPM_TRIE);
//     __uint(max_entries, 1024);
//     __type(key, struct path_key);
//     __type(value, __u32);
//     __uint(map_flags, BPF_F_NO_PREALLOC); // Required for LPM Trie
// } secure_paths SEC(".maps");

// Define a map for process information (like network usage/sec and trust score)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, pid_t);
    __type(value, bpf_proc_map_val_t);
} proc_info SEC(".maps");

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct trace_event_raw_sys_enter_openat {
    struct trace_entry ent;
    int __unused;  // This accounts for the padding/alignment in the format file
    long int dfd;
    const char *filename;
    long int flags;
    long int mode;
};

struct trace_event_raw_sys_enter_unlinkat {
    struct trace_entry ent;
    long int id;           // Syscall ID (usually hidden/unused in specific TPs)
    long int dfd;          // Directory File Descriptor
    const char *pathname;  // Pointer to the filename string in userspace
    long int flag;         // Flags (e.g., AT_REMOVEDIR)
};

struct trace_event_raw_sys_enter_renameat2 {
    struct trace_entry ent;
    long int id;
    long int olddfd;      // Source directory FD
    const char *oldname;  // Source path pointer
    long int newdfd;      // Destination directory FD
    const char *newname;  // Destination path pointer
    unsigned int flags;   // Rename flags (e.g., RENAME_EXCHANGE)
};

struct sock_length_args {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;

    void *skaddr;  // The actual socket pointer
    int ret;       // Number of bytes (the length)
};

// Returns the value associated with the key (pid) and creates a new entry if
// needed
static bpf_proc_map_val_t *get_proc_map_val(pid_t pid) {
    // Create entry for pid if it does not exist
    bpf_proc_map_val_t *value = bpf_map_lookup_elem(&proc_info, &pid);
    if (!value) {
        bpf_proc_map_val_t initial = {};
        bpf_map_update_elem(&proc_info, &pid, &initial, BPF_ANY);
        // Re-lookup because the verifier needs to see a valid pointer
        value = bpf_map_lookup_elem(&proc_info, &pid);
    }

    return value;
}

SEC("tp/syscalls/sys_enter_openat")
int handle_openat_enter(struct trace_event_raw_sys_enter_openat *ctx) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;

    if (bpf_map_lookup_elem(&ignored_pids, &pid)) return 0;

    // Update counters
    bpf_proc_map_val_t *value = get_proc_map_val(pid);
    if (!value) return 0;
    __sync_fetch_and_add(&value->openat_count, 1);

    // Allocate ringbuffer
    struct open_unlink_event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) return 0;

    // Special counter for sensitive paths
    bpf_probe_read_user_str(&e->path, sizeof(e->path), ctx->filename);
    // __sync_fetch_and_add(&value->senstive_file_acc_count,
    // is_sens_path(sens_path_set, e->path));

    e->pid = pid;
    e->id = SYSCALL_OPENAT;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_unlinkat")
int handle_unlinkat_enter(struct trace_event_raw_sys_enter_unlinkat *ctx) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;

    struct sock soc;
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) return 0;

    // Update counter
    bpf_proc_map_val_t *value = get_proc_map_val(pid);
    if (!value) return 0;
    __sync_fetch_and_add(&value->unlink_count, 1);

    // Allocate ringbuffer
    struct open_unlink_event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) return 0;

    // Fill and submit
    e->pid = pid;
    e->id = SYSCALL_UNLINKAT;
    bpf_probe_read_user_str(&e->path, sizeof(e->path), ctx->pathname);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_renameat2")
int handle_renameat2_enter(struct trace_event_raw_sys_enter_renameat2 *ctx) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;

    if (bpf_map_lookup_elem(&ignored_pids, &pid)) return 0;

    // Update counter
    bpf_proc_map_val_t *value = get_proc_map_val(pid);
    if (!value) return 0;
    __sync_fetch_and_add(&value->renameat_count, 1);

    // Allocate ringbuffer
    struct rename_event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) return 0;

    // Fill and submit
    e->pid = pid;
    e->id = SYSCALL_RENAMEAT2;
    bpf_probe_read_user_str(&e->old_path, sizeof(e->old_path), ctx->oldname);
    bpf_probe_read_user_str(&e->new_path, sizeof(e->new_path), ctx->newname);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

// TODO: These functions would benefit from a helper for common operations
SEC("tp/sock/sock_send_length")
int handle_send(struct sock_length_args *ctx) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;

    // Check ignored PIDs
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) return 0;

    struct sock *sk = (struct sock *)ctx->skaddr;

    // Skip IPv6, Unix Sockets, etc.
    uint16_t family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET) return 0;

    bpf_proc_map_val_t *value = get_proc_map_val(pid);
    if (!value) return 0;

    // Increment counters based on the socket type
    uint16_t type;
    type = BPF_CORE_READ(sk, sk_type) & 0xf;

    if (type == SOCK_STREAM)
        __sync_fetch_and_add(&value->tcp_send_byte_count, ctx->ret);
    else if (type == SOCK_DGRAM)
        __sync_fetch_and_add(&value->udp_send_byte_count, ctx->ret);

    return 0;
}

SEC("tp/sock/sock_recv_length")
int handle_recv(struct sock_length_args *ctx) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;

    // Check ignored PIDs
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) return 0;

    struct sock *sk = (struct sock *)ctx->skaddr;

    // Skip IPv6, Unix Sockets, etc.
    uint16_t family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET) return 0;

    bpf_proc_map_val_t *value = get_proc_map_val(pid);
    if (!value) return 0;

    // Increment counters based on the socket type
    uint16_t type;
    type = BPF_CORE_READ(sk, sk_type) & 0xf;

    if (type == SOCK_STREAM)
        __sync_fetch_and_add(&value->tcp_recv_byte_count, ctx->ret);
    else if (type == SOCK_DGRAM)
        __sync_fetch_and_add(&value->udp_recv_byte_count, ctx->ret);

    return 0;
}

SEC("lsm/socket_accept")
int BPF_PROG(block_untrusted_accept, struct socket *sock,
             struct socket *newsock) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;

    // Ignore our and kernel pids
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) return 0;

    // Update counter
    bpf_proc_map_val_t *value = get_proc_map_val(pid);
    if (!value) return 0;
    __sync_fetch_and_add(&value->accept_count, 1);

    // Allocate ringbuffer
    struct net_event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) return 0;

    // Fill and submit without port and ip(as this does not have access to them)
    e->id = SYSCALL_ACCEPT;
    e->pid = pid;
    bpf_ringbuf_submit(e, 0);

    return 0;  // ALLOW the connection
}

SEC("lsm/socket_connect")
int BPF_PROG(block_connect, struct socket *sock, struct sockaddr *address,
             int addrlen) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;

    // Ignore our and kernel pids
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) return 0;

    // Only care about internet connections
    if (address->sa_family != AF_INET) return 0;

    // Update counter
    bpf_proc_map_val_t *value = get_proc_map_val(pid);
    if (!value) return 0;
    __sync_fetch_and_add(&value->connect_count, 1);

    // Cast, we only need the acutal address info now
    struct sockaddr_in *local_addr = (struct sockaddr_in *)address;

    // Allocate ringbuffer
    struct net_event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) return 0;

    // Fill and Submit
    e->id = SYSCALL_CONNECT;
    e->pid = pid;

    // TODO: Might actually be useful to convert the ip to host encoding
    // Not doing so for the moment as printing gets annoying
    e->ip = local_addr->sin_addr.s_addr;
    e->port = bpf_ntohs(local_addr->sin_port);

    bpf_ringbuf_submit(e, 0);

    // TODO: Restrict access based on trust score

    return 0;
}

SEC("tp/task/task_newtask")
int handle_new_task(struct trace_event_raw_task_newtask *ctx) {
    u32 parent_pid = bpf_get_current_pid_tgid() >> 32;
    u32 child_pid = ctx->pid;

    // Ignore our and kernel pids
    if (bpf_map_lookup_elem(&ignored_pids, &parent_pid)) return 0;

    // Update counters
    bpf_proc_map_val_t *value = get_proc_map_val(parent_pid);
    if (!value) return 0;

    uint8_t is_thread = (ctx->clone_flags & CS_CLONE_THREAD) != 0;
    if (is_thread)
        __sync_fetch_and_add(&value->clone_th_count, 1);
    else
        __sync_fetch_and_add(&value->clone_proc_count, 1);

    // Allocate ringbuffer
    proc_event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) return 0;

    // Differentiate between threads and processes
    e->is_thread = is_thread;
    e->pid = parent_pid;
    e->id = SYSCALL_CLONE;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(trace_bprm_check, struct linux_binprm *bprm) {
    uint32_t pid = bpf_get_current_pid_tgid() >> 32;

    // Ignore our and kernel pids
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) return 0;

    // Update counter
    bpf_proc_map_val_t *value = get_proc_map_val(pid);
    if (!value) return 0;
    __sync_fetch_and_add(&value->exec_count, 1);

    // Allocate ringbuffer
    proc_event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) return 0;

    // Fill and submit
    e->id = SYSCALL_EXECVE;
    e->pid = pid;

    // Useful: get the actual filename for static analysis
    // const char *path_ptr = BPF_CORE_READ(bprm, filename);
    // if (path_ptr) {
    //     bpf_probe_read_str(&e->bprm.filename, sizeof(e->bprm.filename),
    //     path_ptr);
    // }

    bpf_ringbuf_submit(e, 0);
    return 0;
}
