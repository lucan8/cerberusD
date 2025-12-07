#include <bpf/libbpf.h>
#include "main.skel.h"

typedef struct event_t {
    int pid;
    char cmd[16];
    char name[64];
} event_t;

int
handle_event(void* ctx, void* data, size_t data_sz) {
    struct event_t* e = data;
    printf("[EVENT]: (Name: %s) PID %d call syscall %s\n", 
           e->cmd, e->pid, e->name);
    return 0;
}

int
main() {
    struct main_bpf* skel = main_bpf__open_and_load();
    main_bpf__attach(skel);

    struct ring_buffer* rb = ring_buffer__new(
        bpf_map__fd(skel->maps.rb),
        handle_event,
        NULL, NULL
    );

    while (true) {
        ring_buffer__poll(rb, 100);
    }
}
