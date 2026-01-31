#pragma once

#include <endian.h>
#include <stdint.h>
#include "syscalls_number.h"

// #define _POSIX_C_SOURCE 199309L // For CLOCK_MONOTONIC

// Fields from the Daemon
#define DAEMON_FIELDS(X)         \
    X(uint64_t, cpu_user, "%lu") \
    X(uint64_t, cpu_sys, "%lu")  \
    X(uint64_t, mem, "%lu")      \
    X(uint64_t, io_read, "%lu")  \
    X(uint64_t, io_write, "%lu")

// Fields from eBPF
#define BPF_FIELDS(X)                           \
    X(uint64_t, openat_count, "%lu")            \
    X(uint64_t, unlink_count, "%lu")            \
    X(uint64_t, renameat_count, "%lu")          \
    X(uint64_t, senstive_file_acc_count, "%lu") \
    X(uint64_t, connect_count, "%lu")           \
    X(uint64_t, accept_count, "%lu")            \
    X(uint64_t, clone_proc_count, "%lu")        \
    X(uint64_t, clone_th_count, "%lu")          \
    X(uint64_t, exec_count, "%lu")              \
    X(uint64_t, tcp_send_byte_count, "%lu")     \
    X(uint64_t, tcp_recv_byte_count, "%lu")     \
    X(uint64_t, udp_send_byte_count, "%lu")     \
    X(uint64_t, udp_recv_byte_count, "%lu")

#ifndef ntohll
#define ntohll(x) be64toh(x)
#endif

#ifndef htonll
#define htonll(x) htobe64(x)
#endif

// TODO: These should somehow be easily accessible to python as well!
int SUCCESS_CODE = 0;
int FAIL_CODE = -1;
int SEND_DATA_PERIOD = 1000;  // Millis
int RB_POLL_PERIOD = 100;    // Millis
int TRUST_PORT = 9302;
int SANDBOX_PORT = 9304;
int CLI_PORT = 9305;
char COMM_ADDR[] = "127.0.0.1";

char PARENT_CGROUP_PATH[] = "/sys/fs/cgroup/sandbox_jail";
char ROOT_CGROUP_PATH[] = "/sys/fs/cgroup";
char SENS_FILES_PATH[] = "../resources/sensitive_files.txt";

typedef enum cli_command{
    CLI_GET_SANDBOXED = 1,
    CLI_UNSANDBOX = 2
} cli_command;

typedef int pid_t;

// TODO: Make a general struct that only has id and pid

typedef struct open_unlink_event_t {
    event_t id;
    pid_t pid;
    char path[128];

} open_unlink_event_t;

typedef struct rename_event_t {
    event_t id;
    pid_t pid;
    char old_path[128];
    char new_path[128];
} rename_event_t;

typedef struct net_event_t {
    event_t id;
    pid_t pid;
    uint16_t port;
    uint32_t ip;
} net_event_t;

typedef struct proc_event_t {
    event_t id;
    pid_t pid;
    char is_thread;
} proc_event_t;

typedef struct proc_trust_score_t {
    pid_t pid;
    uint16_t score;
} proc_trust_score_t;

typedef struct cli_proc_info_t{
    pid_t pid;
    char cmd[128];
    uint16_t trust_score;
};

// This is the struct that will be used for all cli responses
// Even though for the query command only cmd will have a value
typedef struct cli_query_t{
    cli_command cmd;
    pid_t pid;
} cli_query_t;

typedef struct bpf_proc_map_val_t {
#define AS_STRUCT(type, name, fmt) type name;
    BPF_FIELDS(AS_STRUCT)
    uint16_t score;
#undef AS_STRUCT
} bpf_proc_map_val_t;

typedef struct daemon_proc_map_val_t {
#define AS_STRUCT(type, name, fmt) type name;
    DAEMON_FIELDS(AS_STRUCT)
#undef AS_STRUCT
} daemon_proc_map_val_t;

typedef struct proc_info_t {
#define AS_STRUCT(type, name, fmt) type name;
    DAEMON_FIELDS(AS_STRUCT)
    BPF_FIELDS(AS_STRUCT)
    uint64_t pid;
#undef AS_STRUCT
} proc_info_t;
