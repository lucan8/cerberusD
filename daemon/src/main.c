#include <bpf/libbpf.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "main.skel.h"
#include "../../util/util.h"
#include <bpf/bpf.h>

//TODO: FIX PYTHON SEND RECEIVE ENDINESS
//TODO: More error checking in main!
//TODO: Recv should perhaps be unblocking

// This holds the extra arguments that are passed to handle_event
struct env {
    int trust_engine_sock_fd;
    int sandbox_sock_fd;
    struct main_bpf* skel;
};

int update_trust_score(const struct main_bpf* skel, pid_t pid, uint16_t score){
      
    // Update map with the process id
    int map_fd = bpf_map__fd(skel->maps.trust_scores);
    int err = bpf_map_update_elem(map_fd, &pid, &score, BPF_ANY);
    if (err)
        perror("Failed to update trust score map");
    else
        printf("PID: %d, SCORE: %d\n", pid, score);
    
    return err;
}

int filter_pid(struct main_bpf *skel, pid_t pid) {
    uint8_t value = 1;
    
    // Update map with the process id
    int map_fd = bpf_map__fd(skel->maps.ignored_pids);
    int err = bpf_map_update_elem(map_fd, &pid, &value, BPF_ANY);
    if (err)
        perror("Failed to update ignore map");
    else
        printf("Filtering PID: %d\n", pid);
    
    return err;
}

int handle_event(void* ctx, void* data, size_t data_sz) {
    struct env *e_ctx = ctx;
    struct event_t* e = data;

    printf("[EVENT]: (Name: %s) PID %d call syscall %s\n", 
        e->cmd, e->pid, syscall_x86_to_string(e->syscall_id));

    // Send the data to the trust engine
    if (send(e_ctx->trust_engine_sock_fd, e, sizeof(struct event_t), 0) < 0) {
        perror("Send to trust failed");
        return FAIL_CODE;
    }

    // Receive category from trust engine
    int category = FAIL_CODE;
    int bytes_recv = recv(e_ctx->trust_engine_sock_fd, &category, sizeof(category), 0);

    // Nothing to receive, early return
    if (bytes_recv <= 0 || category < 0)
        return SUCCESS_CODE;

    // Update bpf map
    category = ntohl(category);
    update_trust_score(e_ctx->skel, e->pid, category);

    // Send pid and score to sandbox daemon
    struct trust_score_map_entry entry = {.pid=e->pid, .score=category};
    entry = ts_entry_to_net(&entry);
    if (send(e_ctx->sandbox_sock_fd, &entry, sizeof(entry), 0) < 0) {
        perror("Send to sandbox failed");
        return FAIL_CODE;
    }
    return SUCCESS_CODE;
}

int filter_trust_engine_pid(struct main_bpf *skel, int trust_engine_sock_fd){
    // Receive pid from trust engine
    pid_t pid = 0;

    // Get trust engine pid
    int err = recv(trust_engine_sock_fd, &pid, sizeof(pid), 0);
    if (err < 0){
        perror("recv trust engine pid");
        return FAIL_CODE;
    }

    // Convert to host byte encoding
    pid = ntohl(pid);
    printf("Received trust engine pid: %d\n", pid);

    // Filter pid
    int resp = htonl(filter_pid(skel, pid));
    
    // Send the error code back to trust
    if (send(trust_engine_sock_fd, &resp, sizeof(resp), 0) < 0) {
        perror("send trust engine response");
        resp = FAIL_CODE;
    }

    return resp;
}


int main() {
    struct env my_env;

    // Setup sockets for trust engine and sandbox
    my_env.trust_engine_sock_fd = init_socket("127.0.0.1", 9301);
    my_env.sandbox_sock_fd = init_socket("127.0.0.1", 9302);

    if (my_env.trust_engine_sock_fd < 0 || my_env.sandbox_sock_fd < 0) 
        return FAIL_CODE;
    
    // Load the skel
    struct main_bpf* skel = main_bpf__open_and_load();
    my_env.skel = skel;
    
    // Define where to pin the trust score map
    const char *pin_path = "/sys/fs/bpf/trust_scores";

    // Check if it's already pinned remove it
    unlink(pin_path);

    // Pin the map
    int err = bpf_map__pin(skel->maps.trust_scores, pin_path);
    if (err) {
        perror("bpf_map__pin on trust scores");
        return FAIL_CODE;
    }

    // Filter daemon(this proc) pid and attach skel
    filter_pid(skel, getpid());

    // Filter trust engine pid
    filter_trust_engine_pid(skel, my_env.trust_engine_sock_fd);

    // Attack skel
    main_bpf__attach(skel);

    // Create ring buffer
    struct ring_buffer* rb = ring_buffer__new(
        bpf_map__fd(skel->maps.rb),
        handle_event,
        &my_env,  // This becomes 'ctx' in the handler
        NULL
    );

    // Receive events
    while (true) {
        ring_buffer__poll(rb, 100);
    }
    
    close(my_env.trust_engine_sock_fd);
    return SUCCESS_CODE;
}