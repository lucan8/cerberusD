#pragma once

#include <endian.h>

#include "syscalls_number.h"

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
// Error codes
const int SUCCESS_CODE = 0;
const int FAIL_CODE = -1;

// Periods
const int SEND_DATA_PERIOD_MS = 300;
const int RB_POLL_PERIOD_MS = 100;

// Networking stuff
const int TRUST_PORT = 9302;
const int SANDBOX_PORT = 9304;
const int CLI_PORT = 9305;
const int SANDBOX_CLI_PORT = 9306;
const char COMM_ADDR[] = "127.0.0.1";

// Cgroup stuff
const char PARENT_CGROUP_PATH[] = "/sys/fs/cgroup/sandbox_jail";
const char ROOT_CGROUP_PATH[] = "/sys/fs/cgroup";
const char SENS_FILES_PATH[] = "../resources/sensitive_files.txt";

const size_t MAX_PROC_CMD_SIZE = 128;

typedef enum CLICommand {
    CLI_GET_SANDBOXED = 1,
    CLI_UNSANDBOX = 2
} CLICommand;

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

typedef struct trust_score_t{
    uint16_t score;
    uint8_t is_sandboxed;
} trust_score_t;

typedef struct cli_proc_info_t {
    pid_t pid;
    char cmd[MAX_PROC_CMD_SIZE];
    uint16_t trust_score;
} cli_proc_info_t;

// The ordering of the fiels matter!
typedef struct vector_cli_proc_info_t {
    size_t size;
    cli_proc_info_t* data;
} vector_cli_proc_info_t;

// This is the struct that will be used for all cli responses
// Even though for the query command only cmd will have a value
typedef struct cli_query_t {
    CLICommand cmd;
    pid_t pid;
} cli_query_t;

typedef struct bpf_proc_map_val_t {
#define AS_STRUCT(type, name, fmt) type name;
    BPF_FIELDS(AS_STRUCT)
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
