#include <arpa/inet.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../../util/defs.h"

void help() {
    printf("Usage: cerberusd COMMAND\n");
    printf("\n");
    printf("Commands:\n");
    printf("help            prints this message\n");
    printf("show            prints all the sandboxed processes\n");
    printf(
        "rescue <pid>    removes process with specified pid from the "
        "sandbox\n");
}

int recv_all(int sockfd, void *buffer, size_t length) {
    size_t total_received = 0;
    char *ptr = (char *)buffer;

    while (total_received < length) {
        ssize_t received =
            recv(sockfd, ptr + total_received, length - total_received, 0);
        if (received <= 0) {
            return EXIT_FAILURE;
        }
        total_received += received;
    }
    return EXIT_SUCCESS;
}

void print_procs() {
    int sock_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (sock_fd < 0) {
        perror("Socket creation failed");
        return;
    }

    struct sockaddr_in serv_addr;
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(CLI_PORT);

    if (inet_pton(AF_INET, COMM_ADDR, &serv_addr.sin_addr) <= 0) {
        perror("Invalid address/ Address not supported");
        close(sock_fd);
        return;
    }

    if (connect(sock_fd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) <
        0) {
        perror("Connection Failed. Is daemon running?");
        close(sock_fd);
        return;
    }

    cli_query_t query;
    query.cmd = CLI_GET_SANDBOXED;
    query.pid = 0;

    if (send(sock_fd, &query, sizeof(query), 0) < 0) {
        perror("Failed to send query");
        close(sock_fd);
        return;
    }

    size_t proc_count = 0;
    if (recv_all(sock_fd, &proc_count, sizeof(proc_count)) < 0) {
        perror("Failed to receive response header");
        close(sock_fd);
        return;
    }

    if (proc_count == 0) {
        printf("No sandboxed processes found.\n");
        close(sock_fd);
        return;
    }

    size_t payload_size = proc_count * sizeof(cli_proc_info_t);
    cli_proc_info_t *procs = malloc(payload_size);

    if (procs == NULL) {
        perror("Memory allocation failed");
        close(sock_fd);
        return;
    }

    if (recv_all(sock_fd, procs, payload_size) < 0) {
        perror("Failed to receive process list");
        free(procs);
        close(sock_fd);
        return;
    }

    printf("%-10s %-15s %-15s %-20s\n", "PID", "Anomaly Score", "Layer",
           "Command");
    printf("------------------------------------------------------------\n");

    const uint8_t layer1_thr = 125;
    for (size_t i = 0; i < proc_count; i++) {
        if (procs[i].trust_score > layer1_thr) {
            printf("%-10d %-15d %-15s %-20.20s...\n", procs[i].pid,
                   procs[i].trust_score, "[Layer 1]", procs[i].cmd);
        }
    }

    free(procs);
    close(sock_fd);
}

void rescue_proc(uint32_t pid) {
    int sock_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (sock_fd < 0) {
        perror("Socket creation failed");
        return;
    }

    struct sockaddr_in serv_addr;
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(CLI_PORT);

    if (inet_pton(AF_INET, COMM_ADDR, &serv_addr.sin_addr) <= 0) {
        perror("Invalid address / Address not supported");
        close(sock_fd);
        return;
    }

    if (connect(sock_fd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) <
        0) {
        perror("Connection Failed. Is cerberusd running?");
        close(sock_fd);
        return;
    }

    cli_query_t query;
    query.cmd = CLI_UNSANDBOX;
    query.pid = pid;

    if (send(sock_fd, &query, sizeof(query), 0) < 0) {
        perror("Failed to send rescue command");
        close(sock_fd);
        return;
    }

    printf("[INFO] Sent rescue request for PID: %d\n", pid);
    close(sock_fd);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("No command specified!\n");
        printf("Use: cerberusd help\n");
        return 1;
    }

    char const *const COMMAND = argv[1];
    if (strcmp(COMMAND, "help") == 0) {
        help();
    } else if (strcmp(COMMAND, "show") == 0) {
        print_procs();
    } else if (strcmp(COMMAND, "rescue") == 0) {
        if (argc < 3) {
            printf("Invalid number of arguments!\n");
            printf("Expected to get pid but none was given\n");
            printf("Use: cerberusd help\n");
            return 1;
        }
        char *raw_pid = argv[2];
        char *endptr;

        uint32_t pid = strtol(raw_pid, &endptr, 10);
        if (raw_pid == endptr) {
            printf("Error: PID is not a number.\n");
            printf("Use: cerberusd help\n");
            return 1;
        }
        rescue_proc(pid);
    }
    return 0;
}
