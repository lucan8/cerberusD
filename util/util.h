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

void print_addr(const struct sockaddr_in* address){
    // Convert binary IP to string
    char addr[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &address->sin_addr, addr, INET_ADDRSTRLEN);

    // Convert network-byte-order port to host-byte-order integer
    int port = ntohs(address->sin_port);

    printf("Addr: (%s, %d)\n", addr, port);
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

    print_addr(&address);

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
    if (bytes_read < 0){
        perror("is_file_empty: read");
        return -1;
    }

    return bytes_read == 0;
}

struct trust_score_map_entry ts_entry_from_net(const struct trust_score_map_entry* net_entry){
    struct trust_score_map_entry res = {.pid = ntohl(net_entry->pid), .score = ntohs(net_entry->score)};
    return res;
}

struct trust_score_map_entry ts_entry_to_net(const struct trust_score_map_entry* net_entry){
    struct trust_score_map_entry res = {.pid = htonl(net_entry->pid), .score = htons(net_entry->score)};
    return res;
}