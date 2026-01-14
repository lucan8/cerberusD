#define BPF_NO_GLOBAL_DATA

#include <stdint.h>
#include <string.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../../util/syscalls_number.h"

//these exist because my machine is dumb and does not automatically know this
#ifndef BPF_MAP_TYPE_RINGBUF
#define BPF_MAP_TYPE_RINGBUF 27
#endif
//remove it when you run locally

typedef int pid_t;

// WARNING: Setting this to 0 will produce massive output!
const pid_t pid_filter = 0;

typedef struct event_t {
    int pid;
    char cmd[16];
    SYSCALL_x86 syscall_id;
} event_t;

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// This matches the format found in:
// /sys/kernel/debug/tracing/events/raw_syscalls/sys_enter/format
struct syscalls_ctx {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;

    long id;
    unsigned long args[6];
};

SEC("tp/raw_syscalls/sys_enter")
int handle_all_syscalls(struct syscalls_ctx* ctx) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;
    if (pid_filter && pid != pid_filter) return 0;

    struct event_t* e;
    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) {
        return 0;
    }

    e->pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&e->cmd, sizeof(e->cmd));
    e->syscall_id = ctx->id;

    // bpf_probe_read_kernel_str(&e->name, sizeof(e->name), syscall_name);

    bpf_ringbuf_submit(e, 0);
    return 0;
}
