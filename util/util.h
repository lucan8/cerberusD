#pragma once

#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include "defs.h"

void print_addr_packed(const struct sockaddr_in* address){
    // Convert binary IP to string
    char addr[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &address->sin_addr, addr, INET_ADDRSTRLEN);
    
    // Convert network-byte-order port to host-byte-order integer
    int port = address->sin_port;

    printf("Addr: (%s, %d)\n", addr, port);
}

void print_addr_unpacked(uint32_t ip, uint16_t port){
    struct sockaddr_in addr;
    addr.sin_addr.s_addr = ip;
    addr.sin_port = port;
    print_addr_packed(&addr);
}

// Returns an incoming connection on (HOST, PORT) address
// Blocks until a connection comes through
int init_server(const char* HOST, int PORT){
    int server_fd;
    struct sockaddr_in address;
    int addrlen = sizeof(address);

    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0){
        perror("init_server: socket failed");
        return -1;
    }

    // Prepare the address struct
    address.sin_family = AF_INET;
    address.sin_port = htons(PORT);

    // Convert string IP to binary. 
    if (inet_pton(AF_INET, HOST, &address.sin_addr) < 0) {
        perror("init_server: inet_pton failed");
        return -1;
    }

    // Bind address to socket
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("init_server: bind failed");
        return -1;
    }

    // Listen for incoming connections
    if (listen(server_fd, 1) < 0){
        perror("init_server: listen failed");
        return -1;
    }

    // Accept incoming connection
    printf("Waiting for connection...\n");
    int new_socket = accept(server_fd, (struct sockaddr *)&address, (socklen_t*)&addrlen);

    print_addr_packed(&address);

    if (new_socket < 0)
        perror("init_server: accept failed");

    return new_socket;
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

int is_file_empty(char *file_path) {
    int fd = open(file_path, O_RDONLY);
    if (fd < 0){
        perror("is_file_empty: open");
        return -1;
    }

    char b;
    int bytes_read = read(fd, &b, 1);
    if (bytes_read < 0)
        perror("is_file_empty: read");
    
    close(fd);

    return bytes_read == 0;
}


// Returns the value associate with arg key found in file at arg path
uint32_t get_value_from_file(const char *path, const char *key) {
    uint64_t val = 0;
    FILE *f = fopen(path, "r");
    if (f == NULL){
        perror("get_value_from_file: fopen");
        return val;
    }

    // printf("Path: %s\n", path);
    char line[256];

    // Read line by line and look for key
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, key, strlen(key)) == 0) {
            sscanf(line + strlen(key), "%lu", &val);
            break;
        }
    }
    
    fclose(f);
    return val;
}

// TODO: THIS SET OF FUNCTIONS WOULD BENEFIT FROM SOME KIND OF MACRO
struct trust_score_map_entry ts_entry_from_net(const struct trust_score_map_entry* net_entry){
    struct trust_score_map_entry res = {.pid = ntohl(net_entry->pid), .score = ntohs(net_entry->score)};
    return res;
}

struct trust_score_map_entry ts_entry_to_net(const struct trust_score_map_entry* h_entry){
    struct trust_score_map_entry res = {.pid = htonl(h_entry->pid), .score = htons(h_entry->score)};
    return res;
}


struct proc_info_t proc_info_to_net(const struct proc_info_t* h_proc_usage){
    struct proc_info_t res = {.pid = ntohll(h_proc_usage->pid), .cpu = ntohll(h_proc_usage->cpu), .mem = ntohll(h_proc_usage->mem),
                              .io_read = ntohll(h_proc_usage->io_read), .io_write = ntohll(h_proc_usage->io_write),
                              .openat_count = ntohll(h_proc_usage->openat_count), .unlink_count = ntohll(h_proc_usage->unlink_count),
                              .renameat_count= ntohll(h_proc_usage->renameat_count), .senstive_file_acc_count = ntohll(h_proc_usage->senstive_file_acc_count),
                              .connect_count = ntohll(h_proc_usage->connect_count)};
    return res;
}

// Only makes the difference between the cummulative fields
// Not used at the moment
struct proc_info_t metrics_diff(const struct proc_info_t* p1_met, const struct proc_info_t* p2_met){
    struct proc_info_t res = {.cpu = p1_met->cpu - p2_met->cpu, .mem = p1_met->mem - p2_met->mem, 
                                    .io_read = p1_met->io_read - p2_met->io_read, .io_write = p1_met->io_write - p2_met->io_write};
    
    return res;
}

void print_proc_met(const struct proc_info_t* p_met){
    printf("PID: %lu, CPU: %lu, MEM: %lu, IO_READ: %lu, IO_WRITE: %lu, OPENAT_COUNT: %lu, UNLINKAT_ COUNT: %lu, RENAMEAT_COUNT: %lu, SENS_COUNT: %lu, CONNECT_COUNT: %lu\n",
           p_met->pid, p_met->cpu, p_met->mem, p_met->io_read, p_met->io_write, p_met->openat_count, p_met->unlink_count,
           p_met->renameat_count, p_met->senstive_file_acc_count, p_met->connect_count);
}