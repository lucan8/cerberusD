#define BPF_NO_GLOBAL_DATA

#include "../vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "../../util/defs.h"

// Can't find em? Define em
#define AF_INET 2

//these exist because my machine is dumb and does not automatically know this
#ifndef BPF_MAP_TYPE_RINGBUF
#define BPF_MAP_TYPE_RINGBUF 27
#endif
//remove it when you run locally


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
    __type(key, pid_t);   // PID
    __type(value, uint8_t);  // Dummy value
} ignored_pids SEC(".maps");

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
    int __unused; // This accounts for the padding/alignment in the format file
    long int dfd;
    const char * filename;
    long int flags;
    long int mode;
};

struct trace_event_raw_sys_enter_unlinkat {
    struct trace_entry ent;
    long int id;           // Syscall ID (usually hidden/unused in specific TPs)
    long int dfd;          // Directory File Descriptor
    const char * pathname; // Pointer to the filename string in userspace
    long int flag;         // Flags (e.g., AT_REMOVEDIR)
};

struct trace_event_raw_sys_enter_renameat2 {
    struct trace_entry ent;
    long int id;
    long int olddfd;      // Source directory FD
    const char * oldname; // Source path pointer
    long int newdfd;      // Destination directory FD
    const char * newname; // Destination path pointer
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

SEC("tp/syscalls/sys_enter_openat")
int handle_openat_enter(struct trace_event_raw_sys_enter_openat *ctx) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;
    
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) 
        return 0;

    struct event_info_file_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) 
        return 0;

    e->pid = pid;
    e->id = SYSCALL_OPENAT;
    bpf_probe_read_user_str(&e->path, sizeof(e->path), ctx->filename);
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_unlinkat")
int handle_unlinkat_enter(struct trace_event_raw_sys_enter_unlinkat *ctx) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;

    struct sock soc;
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) 
        return 0;

    struct event_info_file_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) 
        return 0;

    e->pid = pid;
    e->id = SYSCALL_UNLINKAT;
    bpf_probe_read_user_str(&e->path, sizeof(e->path), ctx->pathname);
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_renameat2")
int handle_renameat2_enter(struct trace_event_raw_sys_enter_renameat2 *ctx) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;

    if (bpf_map_lookup_elem(&ignored_pids, &pid)) 
        return 0;

    struct event_info_rename_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) 
        return 0;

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
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) 
        return 0;
    
    struct sock *sk = (struct sock *)ctx->skaddr;
    
    // Skip IPv6, Unix Sockets, etc.
    uint16_t family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET)
        return 0; 

    // Create entry for pid if it does not exist
    bpf_proc_map_val_t* value = bpf_map_lookup_elem(&proc_info, &pid);
    if (!value) {
        bpf_proc_map_val_t initial = {};
        bpf_map_update_elem(&proc_info, &pid, &initial, BPF_ANY);
        // Re-lookup because the verifier needs to see a valid pointer
        value = bpf_map_lookup_elem(&proc_info, &pid);
    }

    // Verifier is really picky
    if (!value) 
        return 0;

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
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) 
        return 0;
    
    struct sock *sk = (struct sock *)ctx->skaddr;
    
    // Skip IPv6, Unix Sockets, etc.
    uint16_t family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET)
        return 0; 

    // Create entry for pid if it does not exist
    bpf_proc_map_val_t* value = bpf_map_lookup_elem(&proc_info, &pid);
    if (!value) {
        bpf_proc_map_val_t initial = {};
        bpf_map_update_elem(&proc_info, &pid, &initial, BPF_ANY);
        // Re-lookup because the verifier needs to see a valid pointer
        value = bpf_map_lookup_elem(&proc_info, &pid);
    }

    // Verifier is really picky
    if (!value) 
        return 0;

    // Increment counters based on the socket type
    uint16_t type;
    type = BPF_CORE_READ(sk, sk_type) & 0xf;
    
    if (type == SOCK_STREAM) // SOCK_STREAM
        __sync_fetch_and_add(&value->tcp_recv_byte_count, ctx->ret);
    else if (type == SOCK_DGRAM) // SOCK_DGRAM
        __sync_fetch_and_add(&value->udp_recv_byte_count, ctx->ret);

    return 0;
}
SEC("lsm/socket_accept")
int BPF_PROG(block_untrusted_accept, struct socket *sock, struct socket *newsock){
    pid_t pid = bpf_get_current_pid_tgid() >> 32;

    // Ignore our and kernel pids
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) 
        return 0;

    // Reserve ringbuffer
    net_event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) 
        return 0;

    // Fill and submit without port and ip(as this does not have access to them)
    e->id = SYSCALL_ACCEPT;
    e->pid = pid;
    bpf_ringbuf_submit(e, 0);


    return 0; // ALLOW the connection
}

SEC("lsm/socket_connect")
int BPF_PROG(block_connect, struct socket *sock, struct sockaddr *address, int addrlen){   
    pid_t pid = bpf_get_current_pid_tgid() >> 32;

    // Ignore our and kernel pids
    if (bpf_map_lookup_elem(&ignored_pids, &pid)) 
        return 0;

    // Only care about internet connections
    if (address->sa_family != AF_INET)
        return 0;

    // Reserve ringbuffer
    net_event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) 
        return 0;
    
    // Cast, we only need the acutal address info now
    struct sockaddr_in* local_addr = (struct sockaddr_in*) address;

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