#include <bpf/libbpf.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "main.skel.h"
#include "../../util/syscalls_number.h"

// POSSIBLE BUGS:
// This is very slow. Every time a syscall happens, you perform a TCP handshake.
// Risk of recursion: If your BPF program monitors connect or send syscalls, your handle_event might trigger a new BPF event, leading to an infinite loop or a system crash.
// Solution: 
typedef struct event_t {
    int pid;
    char cmd[16];
    SYSCALL_x86 syscall_id;
} event_t;

// This holds the extra arguments that are passed to handle_event
struct env {
    int sockfd;
};

int
init_socket(const char* HOST, int PORT){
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

    struct main_bpf* skel = main_bpf__open_and_load();
    main_bpf__attach(skel);

    struct ring_buffer* rb = ring_buffer__new(
        bpf_map__fd(skel->maps.rb),
        handle_event,
        &my_env,  // This becomes 'ctx' in the handler
        NULL
    );

    while (true) {
        ring_buffer__poll(rb, 100);
    }
    
    close(my_env.sockfd);
    return 0;
}
