#pragma once

#include "syscalls_number.h"
#include <stdint.h>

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