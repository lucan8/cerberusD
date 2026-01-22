#include <bpf/libbpf.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "main.skel.h"
#include "../../util/syscalls_number.h"
#include <bpf/bpf.h>

//TODO: More error checking in main!
//TODO: Recv should perhaps be unblocking

typedef int pid_t;

typedef struct event_t {
    pid_t pid;
    char cmd[16];
    SYSCALL_x86 syscall_id;
} event_t;

// struct trust_score_map_entry{
//     pid_t pid;
//     uint8_t score;
// };

// This holds the extra arguments that are passed to handle_event
struct env {
    int trust_engine_sock_fd;
    struct main_bpf* skel;
};

// struct trust_score_map_entry ts_entry_from_net(const struct trust_score_map_entry net_entry){
//     struct trust_score_map_entry res = {.pid = ntohl(net_entry.pid), .score = ntohl(net_entry.score)};
//     return res;
// }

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

int init_socket(const char* HOST, int PORT){
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if(sock < 0){
        perror("Error creating socket\n");
        return -1;
    }
    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(PORT);
    inet_pton(AF_INET, HOST, &serv_addr.sin_addr);
    
    if (connect(sock, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) < 0) {
        perror("Connection Failed");
        close(sock);
        return -1;
    }
    return sock;
}


int handle_event(void* ctx, void* data, size_t data_sz) {
    struct env *e_ctx = ctx;
    struct event_t* e = data;

    // Send the data to the trust engine
    if (send(e_ctx->trust_engine_sock_fd, e, sizeof(struct event_t), 0) < 0) {
        perror("Send failed");
        return -1;
    }

    // Receive category from trust engine and update map
    int category = 0;
    if (recv(e_ctx->trust_engine_sock_fd, &category, sizeof(category), 0) > 0 && category >= 0){
        printf("Received net category %d\n", category);
        category = ntohl(category);
        update_trust_score(e_ctx->skel, e->pid, category);
    }

    printf("[EVENT]: (Name: %s) PID %d call syscall %s\n", 
           e->cmd, e->pid, syscall_x86_to_string(e->syscall_id));
    return 0;
}

int filter_trust_engine_pid(struct main_bpf *skel, int trust_engine_sock_fd){
    // Receive pid from trust engine
    pid_t pid = 0;

    // Get trust engine pid
    int err = recv(trust_engine_sock_fd, &pid, sizeof(pid), 0);
    if (err < 0){
        perror("recv trust engine pid");
        return -1;
    }

    // Convert to host byte encoding
    pid = ntohl(pid);
    printf("Received trust engine pid: %d\n", pid);

    char* resp = "GOT_PID";
    int ret = 0;

    // Filter pid
    if (filter_pid(skel, pid)){
        resp = "FILTER_PID_FAILED";
        ret = -1;
    }

    // Send response(even if filter is unsuccessfull)
    if (send(trust_engine_sock_fd, resp, strlen(resp), 0) < 0) {
        perror("send trust engine response");
        ret = -1;
    }

    return ret;
}


int main() {
    struct env my_env;
    my_env.trust_engine_sock_fd = init_socket("127.0.0.1", 9301);
    if (my_env.trust_engine_sock_fd < 0) 
        return 1;
    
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
        return -1;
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
    return 0;
}