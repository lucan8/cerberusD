#include <bpf/libbpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include<netinet/in.h>
#include "main.skel.h"
#include "../../util/syscalls_number.h"


typedef struct event_t {
    int pid;
    char cmd[16];
    SYSCALL_x86 syscall_id;
} event_t;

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
int
handle_event(void* ctx, void* data, size_t data_sz) {
    struct event_t* e = data;
    // TODO: how do I give more parameters to the handle_event call?
    // int global_sock = init_socket("127.0.0.1", 9300);
    // if (global_sock < 0) return -1;
    
    // if (send(global_sock, e, sizeof(struct event_t), 0) < 0) {
    //     perror("Send failed - connection might be broken");
    //     close(global_sock);
    //     global_sock = -1; 
    //     return -1;
    // }
    
    // int category = 0;
    // ssize_t net_val= recv(global_sock, &category, sizeof(category), 0);
    
    //the server must have talked back if we get here, recv is blocking
    // if(net_val > 0){
    //     int response = ntohl(net_val);
    //     int pid = e -> pid;
    //     printf("Categoria lui %d: %d\n", e->pid, &response);
    // }
    printf("[EVENT]: (Name: %s) PID %d call syscall %s\n", 
           e->cmd, e->pid, syscall_x86_to_string(e->syscall_id));
    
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
