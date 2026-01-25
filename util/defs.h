#pragma once

#include "syscalls_number.h"
#include <stdint.h>
#include <endian.h>

#ifndef ntohll
#define ntohll(x) be64toh(x)
#endif

#ifndef htonll
#define htonll(x) htobe64(x)
#endif

//TODO: These should somehow be easily accessible to python as well!
int SUCCESS_CODE = 0;
int FAIL_CODE = -1;
int SEND_DATA_FREQ = 1; //Seconds

char PARENT_CGROUP_PATH[] =  "/sys/fs/cgroup/sandbox_jail";
char ROOT_CGROUP_PATH[] = "/sys/fs/cgroup";

typedef int pid_t;

typedef struct event_t {
    pid_t pid;
    char cmd[16];
    SYSCALL_x86 syscall_id;
} event_t;

struct trust_score_map_entry{
    pid_t pid;
    uint16_t score;
};

// Can be used to hold information such as cpu usage, mem usage
// But it could be used for limits as well (max_cpu, max_mem etc..., TODO)
struct proc_info_t{
    uint64_t cpu;
    uint64_t mem;
    uint64_t io_read;
    uint64_t io_write;
    uint64_t pid; // This should actually be pid_t, but due to memory allignment it becomes a uint64_t
};