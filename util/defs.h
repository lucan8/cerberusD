#pragma once

#include "syscalls_number.h"
#include <stdint.h>
#include <endian.h>

// #define _POSIX_C_SOURCE 199309L // For CLOCK_MONOTONIC

#ifndef ntohll
#define ntohll(x) be64toh(x)
#endif

#ifndef htonll
#define htonll(x) htobe64(x)
#endif

//TODO: These should somehow be easily accessible to python as well!
int SUCCESS_CODE = 0;
int FAIL_CODE = -1;
int SEND_DATA_PERIOD = 1000; //Millis
int RB_POLL_PERIOD = 100; //Millis

char PARENT_CGROUP_PATH[] =  "/sys/fs/cgroup/sandbox_jail";
char ROOT_CGROUP_PATH[] = "/sys/fs/cgroup";
char SENS_FILES_PATH[] = "../resources/sensitive_files.txt";

typedef int pid_t;


typedef struct event_info_file_t {
    event_t id;
    pid_t pid;
    char path[128];

} event_info_file_t;

typedef struct event_info_rename_t {
    event_t id;
    pid_t pid;
    char old_path[128];
    char new_path[128];
} event_info_rename_t;

struct trust_score_map_entry{
    pid_t pid;
    uint16_t score;
};

// Can be used to hold information such as cpu usage, mem usage
// But it could be used for limits as well (max_cpu, max_mem etc..., TODO)
typedef struct proc_info_t{
    uint64_t cpu;
    uint64_t mem;
    uint64_t io_read;
    uint64_t io_write;
    // These should not be uint64_t by any means
    // TODO: Give them their approiate types
    uint64_t openat_count;
    uint64_t unlink_count;
    uint64_t renameat_count;
    uint64_t senstive_file_acc_count;
    uint64_t pid; // This should actually be pid_t, but due to memory allignment it becomes a uint64_t
} proc_info_t;