#include <bpf/libbpf.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "main.skel.h"
#include "../../util/syscalls_number.h"
#include <bpf/bpf.h>

typedef int pid_t;

typedef struct event_t {
    pid_t pid;
    char cmd[16];
    SYSCALL_x86 syscall_id;
} event_t;

// This holds the extra arguments that are passed to handle_event
struct env {
    int sockfd;
};

void filter_pid(struct main_bpf *skel, pid_t pid) {
    uint8_t value = 1;
    
    // Update map with the process id
    int map_fd = bpf_map__fd(skel->maps.ignored_pids);
    if (bpf_map_update_elem(map_fd, &pid, &value, BPF_ANY) != 0) {
        perror("Failed to update ignore map");
    } else {
        printf("Filtering PID: %d\n", pid);
    }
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
    if (send(e_ctx->sockfd, e, sizeof(struct event_t), 0) < 0) {
        perror("Send failed");
        return -1;
    }

    // Receive category from trust engine
    int category = 0;
    if (recv(e_ctx->sockfd, &category, sizeof(category), 0) > 0) 
        printf("Category: %d\n", ntohl(category));

    printf("[EVENT]: (Name: %s) PID %d call syscall %s\n", 
           e->cmd, e->pid, syscall_x86_to_string(e->syscall_id));
    return 0;
}

int main() {
    struct env my_env;
    my_env.sockfd = init_socket("127.0.0.1", 9301);
    if (my_env.sockfd < 0) return 1;
    
    // Load the skel
    struct main_bpf* skel = main_bpf__open_and_load();
    
    // Filter process pid and attach skel
    filter_pid(skel, getpid());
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
    
    close(my_env.sockfd);
    return 0;
}