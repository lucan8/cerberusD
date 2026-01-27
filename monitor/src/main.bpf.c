#define BPF_NO_GLOBAL_DATA

#include <linux/socket.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../../util/defs.h"
#include <bpf/bpf_endian.h>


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

// Define a map for trust scores
// Possible overflow bug: using byte for value in the ideea that trust score is between 0-100
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, pid_t);   // PID
    __type(value, uint16_t); // Trust Score (0-100), put 2 bytes just for safety
    __uint(pinning, LIBBPF_PIN_BY_NAME); // Tells libbpf to support pinning to allow access to the map for outside procs
} trust_scores SEC(".maps");

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct trace_entry {
    unsigned short type;
    unsigned char  flags;
    unsigned char  preempt_count;
    int            pid;
};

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
    struct net_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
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