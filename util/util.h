#pragma once

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>

#include "defs.h"

void print_addr_packed(const struct sockaddr_in* address) {
    // Convert binary IP to string
    char addr[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &address->sin_addr, addr, INET_ADDRSTRLEN);

    // Convert network-byte-order port to host-byte-order integer
    int port = address->sin_port;

    printf("Addr: (%s, %d)\n", addr, port);
}

void print_addr_unpacked(uint32_t ip, uint16_t port) {
    struct sockaddr_in addr;
    addr.sin_addr.s_addr = ip;
    addr.sin_port = port;
    print_addr_packed(&addr);
}

// Returns the socket fd after calling bind and listen
int init_server(const char* host, int port) {
    int server_fd;
    struct sockaddr_in address;

    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("init_server: socket failed");
        return FAIL_CODE;
    }

    // Prepare the address struct
    address.sin_family = AF_INET;
    address.sin_port = htons(port);

    // Convert string IP to binary.
    if (inet_pton(AF_INET, host, &address.sin_addr) < 0) {
        perror("init_server: inet_pton failed");
        return FAIL_CODE;
    }

    // Bind address to socket
    if (bind(server_fd, (struct sockaddr*)&address, sizeof(address)) < 0) {
        perror("init_server: bind failed");
        return FAIL_CODE;
    }

    // Listen for incoming connections
    if (listen(server_fd, 3) < 0) {
        perror("init_server: listen failed");
        return FAIL_CODE;
    }

    return server_fd;
}

// Returns an incoming connection on (HOST, PORT) address
// Blocks until a connection comes through
int init_server_with_accept(const char* host, int port) {
    int server_fd = init_server(host, port);
    if (server_fd < 0) return FAIL_CODE;

    struct sockaddr_in address;
    int addrlen = sizeof(address);

    // Accept incoming connection
    printf("Waiting for connection...\n");
    int new_socket =
        accept(server_fd, (struct sockaddr*)&address, (socklen_t*)&addrlen);

    // Don't need this anymore
    close(server_fd);

    if (new_socket < 0) perror("init_server: accept failed");

    print_addr_packed(&address);

    return new_socket;
}

int init_socket(const char* HOST, int PORT) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        perror("Error creating socket\n");
        return FAIL_CODE;
    }
    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(PORT);
    inet_pton(AF_INET, HOST, &serv_addr.sin_addr);

    if (connect(sock, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) < 0) {
        perror("Connection Failed");
        close(sock);
        return FAIL_CODE;
    }
    return sock;
}

int is_file_empty(char* file_path) {
    int fd = open(file_path, O_RDONLY);
    if (fd < 0) {
        perror("is_file_empty: open");
        return FAIL_CODE;
    }

    char b;
    int bytes_read = read(fd, &b, 1);
    if (bytes_read < 0) perror("is_file_empty: read");

    close(fd);

    return bytes_read == 0;
}

int directory_exists(char* dir_name){
    DIR* dir = opendir(dir_name);
    if (dir) {
        closedir(dir);
        return 1;
    } else if (ENOENT == errno) {
        return 0;
    } else {
        perror("directory_exists: opendir");
        return FAIL_CODE;
    }
}

// Returns the value associate with arg key found in file at arg path
uint32_t get_value_from_file(const char* path, const char* key) {
    uint64_t val = 0;
    FILE* f = fopen(path, "r");
    if (f == NULL) {
        perror("[WARN]: get_value_from_file: fopen");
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

// Free memory, invalidate pointer set size to 0
void cleanup_cli_vec(vector_cli_proc_info_t* vec) {
    free(vec->data);
    vec->data = NULL;
    vec->size = 0;
}

// TODO: THIS SET OF FUNCTIONS WOULD BENEFIT FROM SOME KIND OF MACRO
struct proc_trust_score_t ts_entry_from_net(
    const struct proc_trust_score_t* net_entry) {
    struct proc_trust_score_t res = {.pid = ntohl(net_entry->pid),
                                     .score = ntohs(net_entry->score)};
    return res;
}

struct proc_trust_score_t ts_entry_to_net(
    const struct proc_trust_score_t* h_entry) {
    struct proc_trust_score_t res = {.pid = htonl(h_entry->pid),
                                     .score = htons(h_entry->score)};
    return res;
}

void merge_daemon_and_bpf_metrics(const daemon_proc_map_val_t* src1,
                                  const bpf_proc_map_val_t* src2,
                                  proc_info_t* dst) {
#define MERGE_D(type, name, fmt) dst->name = src1->name;
#define MERGE_B(type, name, fmt) dst->name = src2->name;
    DAEMON_FIELDS(MERGE_D)
    BPF_FIELDS(MERGE_B)
#undef MERGE_D
#undef MERGE_B
}

struct proc_info_t proc_info_to_net(const struct proc_info_t* h) {
    struct proc_info_t res;
#define CONV(type, name, fmt) \
    res.name = (sizeof(type) == 8) ? htonll(h->name) : htons(h->name);
    DAEMON_FIELDS(CONV)
    BPF_FIELDS(CONV)
    res.pid = htonll(h->pid);
#undef CONV
    return res;
}

// p2 - p1
daemon_proc_map_val_t metrics_diff_daemon(const daemon_proc_map_val_t* p1,
                                          const daemon_proc_map_val_t* p2) {
    daemon_proc_map_val_t res = {0};
#define DIFF(type, name, fmt) res.name = p2->name - p1->name;
    DAEMON_FIELDS(DIFF)
#undef DIFF
    return res;
}

// Shallow copy from src to dst
void metrics_copy_daemon(const daemon_proc_map_val_t* src,
                         daemon_proc_map_val_t* dst) {
#define COPY(type, name, fmt) dst->name = src->name;
    DAEMON_FIELDS(COPY)
#undef COPY
}

// Shallow copy from src to dst
void metrics_copy_ebpf(const bpf_proc_map_val_t* src, bpf_proc_map_val_t* dst) {
#define COPY(type, name, fmt) dst->name = src->name;
    BPF_FIELDS(COPY)
#undef COPY
}

void print_proc_met(const proc_info_t* p) {
    printf("[DEBUG]: PID: %lu, ", p->pid);
#define PRINT(type, name, fmt) printf(#name ": " fmt ", ", p->name);
    DAEMON_FIELDS(PRINT)
    BPF_FIELDS(PRINT)
#undef PRINT
    printf("\n");
}

void print_cli_proc_info(const cli_proc_info_t* p) {
    printf("[DEBUG]: PID: %d, CMD: %s, SCORE: %u\n", p->pid, p->cmd,
           p->trust_score);
}
