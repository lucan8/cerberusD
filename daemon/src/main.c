#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <dirent.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#include "../../util/util.h"
#include "main.skel.h"
#include "uthash.h"

// TODO: STOP DOING CUMMULATIVE FETCHING
// TODO: Add ocasional pid clean-up, this needs to be done for the hashmap and
// cgroups!
// TODO: Some code refactoring
// TODO: More error checking in main!
// TODO: Ignore kernel processes and other daemons like systemd

// A struct holding an entry for a map with key - pid, value -
// daemon_proc_map_val_t
// TODO: Change name to represent that it's a daemon thing
typedef struct daemon_p_info_entry {
    pid_t pid;
    struct daemon_proc_map_val_t proc_info;
    UT_hash_handle hh;
} daemon_p_info_entry;

// Struct holding mostly stuff that would need to be global variables
// TODO: Keep only the file descriptors of the map instead of the skel
struct env {
    int trust_engine_sock_fd;
    int sandbox_sock_fd;

    struct main_bpf* skel;
    int ignore_pids_map_fd;
    int proc_info_map_fd;  // Map from ebpf

    daemon_p_info_entry* p_info_map;  // Userspace only map
    struct pollfd timers[2];  // [0] is ringbuffer, [1] is the send timer
};

int create_ms_timer(int interval_ms) {
    int tfd = timerfd_create(CLOCK_MONOTONIC, 0);
    if (tfd < 0) {
        perror("create_ms_timer: timerfd_create");
        return FAIL_CODE;
    }
    struct itimerspec its;

    // Initial expiration
    its.it_value.tv_sec = interval_ms / 1000;
    its.it_value.tv_nsec = (interval_ms % 1000) * 1000000;

    // Interval for repeat
    its.it_interval.tv_sec = interval_ms / 1000;
    its.it_interval.tv_nsec = (interval_ms % 1000) * 1000000;

    timerfd_settime(tfd, 0, &its, NULL);
    return tfd;
}

// Populates sens_path_set with paths founds in filename
// int load_sensitive_paths(sens_path_entry_t** sens_path_set, const char
// *filename) {
//     FILE *fp = fopen(filename, "r");
//     if (!fp) {
//         perror("[ERROR]: load_sensitive_paths: Failed to open sensitive
//         list"); return FAIL_CODE;
//     }

//     char line[128];
//     while (fgets(line, sizeof(line), fp)) {
//         // Remove trailing newline
//         line[strcspn(line, "\n")] = 0;
//         printf("Loaded sensitive file: %s\n", line);

//         struct sens_path_entry_t *entry = malloc(sizeof(sens_path_entry_t));
//         strncpy(entry->path, line, sizeof(entry->path) - 1);
//         entry->path[sizeof(entry->path) - 1] = '\0';
//         // Add to HashSet
//         HASH_ADD_STR(*sens_path_set, path, entry);
//     }

//     fclose(fp);
//     return SUCCESS_CODE;
// }

// Get the entry with key pid(and create it if needed)
daemon_p_info_entry* get_daemon_p_info_entry(daemon_p_info_entry** p_info_map,
                                             pid_t pid) {
    struct daemon_p_info_entry* entry;

    // Look for pid in map
    HASH_FIND_INT(*p_info_map, &pid, entry);

    if (entry == NULL) {
        // printf("[DEBUG]: CREATED NEW ENTRY\n");
        entry = malloc(sizeof(daemon_p_info_entry));
        entry->pid = pid;
        memset(&entry->proc_info, 0, sizeof(daemon_proc_map_val_t));
        HASH_ADD_INT(*p_info_map, pid, entry);
    }

    return entry;
}

// Userspace function for getting the value found in map represented by fd at
// key pid Also creates the entry if needed out_val should be empty (zeroed),
// otherwise you are gonna get garbage for new entries
int get_proc_map_val(int fd, pid_t pid, bpf_proc_map_val_t* out_val) {
    // Populate out_val
    int err = bpf_map_lookup_elem(fd, &pid, &out_val);

    if (err) {
        if (errno == ENOENT) {  // Create new entry
            bpf_proc_map_val_t init = {};
            bpf_map_update_elem(fd, &pid, &init, BPF_ANY);
        } else {  // Plain ol erorrs
            perror("get_proc_map_val: bpf_map_lookup_elem");
        }
    }

    return err;
}

int update_trust_score(int proc_info_fd, pid_t pid, uint16_t score) {
    // TODO: Check that it is in the user space map(cause the proc might be
    // already dead)

    // Get value at pid and set new score
    bpf_proc_map_val_t proc_info = {};
    get_proc_map_val(proc_info_fd, pid, &proc_info);
    proc_info.score = score;

    // Update the bpf map
    int err = bpf_map_update_elem(proc_info_fd, &pid, &proc_info, BPF_ANY);
    if (err)
        perror("Failed to update trust score map");
    else
        printf("[DEBUG]: PID: %d, SCORE: %d\n", pid, score);
    return err;
}

int filter_pid(int ignore_pids_map_fd, pid_t pid) {
    uint8_t value = 1;

    int err = bpf_map_update_elem(ignore_pids_map_fd, &pid, &value, BPF_ANY);
    if (err)
        perror("Failed to update ignore map");
    else
        printf("Filtering PID: %d\n", pid);

    return err;
}

// Returns the trust score/category
// Possible bug if the category/trust score is 0 it will be confused with
// SUCCESS_CODE
int send_metrics_to_trust(const struct env* e,
                          const struct proc_info_t* proc_usage) {
    struct proc_info_t proc_usage_net = proc_info_to_net(proc_usage);

    // Send the data to the trust engine
    if (send(e->trust_engine_sock_fd, &proc_usage_net,
             sizeof(struct proc_info_t), 0) < 0) {
        perror("Send to trust failed");
        return FAIL_CODE;
    }

    // Receive category from trust engine
    int category = FAIL_CODE;
    int bytes_recv =
        recv(e->trust_engine_sock_fd, &category, sizeof(category), 0);

    // Nothing to receive, early return
    if (bytes_recv <= 0 || category < 0) return SUCCESS_CODE;

    // Update bpf map
    category = ntohl(category);
    update_trust_score(e->proc_info_map_fd, proc_usage->pid, category);

    return category;
}

int send_trust_score_to_sandbox(const struct env* e,
                                const struct proc_trust_score_t* entry) {
    struct proc_trust_score_t entry_ns = ts_entry_to_net(entry);
    if (send(e->sandbox_sock_fd, &entry_ns, sizeof(entry_ns), 0) < 0) {
        perror("Send to sandbox failed");
        return FAIL_CODE;
    }
    return SUCCESS_CODE;
}

// Checks if a path is sensitive
// Improvement: use a trie
// bool is_sens_path(sens_path_entry_t* sens_path_set, const char* path){
//     sens_path_entry_t *sens_entry, *tmp;
//     HASH_FIND_STR(sens_path_set, path, sens_entry);

//     // unsigned int num_items = HASH_COUNT(sens_path_set);
//     // printf("[DEBUG]: Hashset currently contains %u items.\n", num_items);

//     // First look into set
//     if (sens_entry){
//         // printf("[DEBUG]: Found senstive path %s\n", sens_entry->path);
//         return true;
//     }
//
//     // Check if the path starts with a sensitive directory
//     HASH_ITER(hh, sens_path_set, sens_entry, tmp) {
//         size_t len = strlen(sens_entry->path);
//         // printf("[DEBUG]: Checking senstive path %s\n", sens_entry->path);
//         if (strncmp(path, sens_entry->path, len) == 0)
//             return true;
//     }

//     return false;
// }

int handle_ev_openat(struct env* env, open_unlink_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d, PATH: %s\n",
           event_t_to_string(data->id), data->pid, data->path);

    return SUCCESS_CODE;
}

int handle_ev_unlinkat(struct env* env, open_unlink_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d, PATH: %s\n",
           event_t_to_string(data->id), data->pid, data->path);

    return SUCCESS_CODE;
}

// TODO: We could also track similar renames like going from file.txt to
// file_enc.txt, helps with ransomware
int handle_ev_renameat2(struct env* env, rename_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d, OLD_PATH: %s, NEW_PATH: %p\n",
           event_t_to_string(data->id), data->pid, data->old_path,
           data->new_path);
    return SUCCESS_CODE;
}

int handle_ev_connect(struct env* env, net_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d, ", event_t_to_string(data->id),
           data->pid);
    print_addr_unpacked(data->ip, data->port);
    return SUCCESS_CODE;
}

int handle_ev_accept(struct env* env, net_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d\n", event_t_to_string(data->id),
           data->pid);
    // print_addr_unpacked(data->ip, data->port);
    return SUCCESS_CODE;
}

int handle_ev_clone(struct env* env, proc_event_t* data) {
    char* clone_type;
    if (data->is_thread)
        clone_type = "THREAD";
    else
        clone_type = "PROC";

    printf("[EVENT]: name: %s, PID: %d, CLONE_TYPE: %s\n",
           event_t_to_string(data->id), data->pid, clone_type);
    return SUCCESS_CODE;
}

int handle_ev_exec(struct env* env, proc_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d\n", event_t_to_string(data->id),
           data->pid);
    return SUCCESS_CODE;
}

int handle_event(void* ctx, void* data, size_t data_sz) {
    struct env* e_ctx = (struct env*)ctx;
    event_t* e_type = (event_t*)data;
    switch (*e_type) {
        case SYSCALL_OPENAT:
            handle_ev_openat(ctx, data);
            break;
        case SYSCALL_UNLINKAT:
            handle_ev_unlinkat(ctx, data);
            break;
        case SYSCALL_RENAMEAT2:
            handle_ev_renameat2(ctx, data);
            break;
        case SYSCALL_CONNECT:
            handle_ev_connect(ctx, data);
            break;
        case SYSCALL_ACCEPT:
            handle_ev_accept(ctx, data);
            break;
        case SYSCALL_CLONE:
            handle_ev_clone(ctx, data);
            break;
        case SYSCALL_EXECVE:
            handle_ev_exec(ctx, data);
            break;
        default:
            printf("[WARN]: Unknown syscall %s\n",
                   event_t_to_string(e_type[0]));
    }
    return SUCCESS_CODE;
}

int get_and_filter_pid(int ignore_map_fd, int sock_fd) {
    // Receive pid from trust engine
    pid_t pid = 0;

    // Get trust engine pid
    int err = recv(sock_fd, &pid, sizeof(pid), 0);
    if (err < 0) {
        perror("get_and_filter_pid: recv pid");
        return FAIL_CODE;
    }

    // Convert to host byte encoding
    pid = ntohl(pid);
    printf("Received pid: %d\n", pid);

    // Filter pid
    int resp = htonl(filter_pid(ignore_map_fd, pid));

    // Send the error code back to trust
    if (send(sock_fd, &resp, sizeof(resp), 0) < 0) {
        perror("get_and_filter_pid: send response");
        resp = FAIL_CODE;
    }

    return resp;
}

// TODO: Maybe get both values at the same time to avoid opening/closing the
// file repeatedly Or at least use get_value_from_file
uint64_t get_io_value(int pid, const char* field) {
    char path[256], line[256];
    uint64_t value = 0;
    snprintf(path, sizeof(path), "/proc/%d/io", pid);

    FILE* fp = fopen(path, "r");
    if (!fp) return 0;

    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, field, strlen(field)) == 0) {
            sscanf(line + strlen(field) + 1, "%lu", &value);
            break;
        }
    }
    fclose(fp);
    return value;
}

// Sets the new metrics
int set_daemon_proc_metrics(pid_t pid, daemon_proc_map_val_t* metrics) {
    char path[256];

    // Get CPU (utime + stime) and RSS from /proc/[pid]/stat
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE* fp = fopen(path, "r");
    if (fp) {
        unsigned long utime, stime;
        unsigned long rss_pages;
        long page_size = sysconf(_SC_PAGESIZE); // Get system page size (usually 4096)

        // We skip 13 fields, capture 14 & 15, skip 8 more, then capture 24
        if (fscanf(fp, 
            "%*d %*s %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu %*d %*d %*d %*d %*d %*d %*d %*d %lu", 
            &utime, &stime, &rss_pages) == 3) {
            
            metrics->cpu_user = utime;
            metrics->cpu_sys = stime;
            
            // Convert pages to Kilobytes to match the VmRSS from /proc/pid/status
            metrics->mem = (rss_pages * page_size) / 1024;
            printf("MEMORY: %d\n", metrics->mem);
        }
        fclose(fp);
    } else {
        perror("[WARN]: get_proc_metrics: fopen on stat path");
    }

    // 3. Get I/O Read/Write
    metrics->io_read = get_io_value(pid, "rchar");
    metrics->io_write = get_io_value(pid, "wchar");

    return SUCCESS_CODE;
}

int cleanup_socks(struct env* e) {
    close(e->trust_engine_sock_fd);
    close(e->sandbox_sock_fd);
    return SUCCESS_CODE;
}

bool is_kernel_thread(int pid) {
    char path[256];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);

    FILE* fp = fopen(path, "r");
    if (!fp) return true;  // If we can't open it, assume it's protected/kernel

    int first_char = fgetc(fp);
    fclose(fp);

    // If cmdline is empty (EOF), it's a kernel thread
    return (first_char == EOF);
}

int talk_to_trust_and_sandbox(const struct env* e,
                              const proc_info_t* proc_info) {
    // Send metrics and get trust score
    int trust_score = send_metrics_to_trust(e, proc_info);

    // Send trust score to sandbox daemon
    if (trust_score > 0) {
        struct proc_trust_score_t entry = {.pid = proc_info->pid,
                                           .score = trust_score};
        send_trust_score_to_sandbox(e, &entry);
    }

    return SUCCESS_CODE;
}

// Scans proc for userspace processes, reads their usage info, and talks with
// trust and sandbox
int run(struct env* e) {
    printf("Sending information about all processes...\n");
    printf("-------------------------------\n");

    pid_t lookup_key, next_key;
    bpf_proc_map_val_t bpf_proc_info;

    // Pass NULL as the 'key' to get the very first entry in the map
    void* cur_key = NULL;

    // pid_t target_pid = 17418;
    while (bpf_map_get_next_key(e->proc_info_map_fd, cur_key, &next_key) == 0) {
        printf("[DEBUG] Processing PID %d\n", next_key);
        printf("-----------------------------------------\n");
        // Get the value associated and remove the entry
        if (bpf_map_lookup_and_delete_elem(e->proc_info_map_fd, &next_key,
                                           &bpf_proc_info) == 0) {
            // Get/Create entry with this pid in daemon map
            daemon_p_info_entry* daemon_proc_info =
                get_daemon_p_info_entry(&e->p_info_map, next_key);

            // Get new data about proc
            daemon_proc_map_val_t new_daemon_proc_info = {};

            set_daemon_proc_metrics(next_key, &new_daemon_proc_info);
            // Get difference and update
            daemon_proc_map_val_t daemon_diff = metrics_diff_daemon(
                &daemon_proc_info->proc_info, &new_daemon_proc_info);
            daemon_diff.mem = new_daemon_proc_info.mem;
            metrics_copy_daemon(&new_daemon_proc_info,
                                &daemon_proc_info->proc_info);

            // Merge them together
            proc_info_t proc_info = {};
            proc_info.pid = next_key;
            merge_daemon_and_bpf_metrics(&daemon_diff, &bpf_proc_info,
                                         &proc_info);

            // Communicate with the other engines
            print_proc_met(&proc_info);
            printf("-----------------------------------------\n");
            talk_to_trust_and_sandbox(e, &proc_info);
            printf("-----------------------------------------\n");
        }

        // Prepare for the next iteration: the current 'next_key'
        // becomes the 'cur_key' for the next call.
        lookup_key = next_key;
        cur_key = &lookup_key;
    }

    if (errno != ENOENT) {
        fprintf(stderr, "Error iterating map: %s\n", strerror(errno));
    } else {
        printf("----------------------------------------\n");
        printf("Iteration complete.\n");
    }

    return SUCCESS_CODE;
}

int main() {
    struct env my_env;

    // Setup sockets for trust engine and sandbox
    my_env.trust_engine_sock_fd = init_socket(COMM_ADDR, TRUST_PORT);
    my_env.sandbox_sock_fd = init_socket(COMM_ADDR, SANDBOX_PORT);

    if (my_env.trust_engine_sock_fd < 0 || my_env.sandbox_sock_fd < 0)
        return FAIL_CODE;

    // Load the skel
    struct main_bpf* skel = main_bpf__open_and_load();
    my_env.skel = skel;
    my_env.ignore_pids_map_fd = bpf_map__fd(skel->maps.ignored_pids);
    my_env.proc_info_map_fd = bpf_map__fd(skel->maps.proc_info);
    my_env.p_info_map = NULL;
    // my_env.sens_path_set = NULL;
    // if (load_sensitive_paths(&my_env.sens_path_set, SENS_FILES_PATH)){
    //     return FAIL_CODE;
    // }

    // Filter daemon(this proc) pid and attach skel
    if (filter_pid(my_env.ignore_pids_map_fd, getpid())) return FAIL_CODE;

    // Filter trust engine pid
    if (get_and_filter_pid(my_env.ignore_pids_map_fd,
                           my_env.trust_engine_sock_fd))
        return FAIL_CODE;

    // Filter sandbox engine pid
    if (get_and_filter_pid(my_env.ignore_pids_map_fd, my_env.sandbox_sock_fd))
        return FAIL_CODE;

    // Attack skel
    main_bpf__attach(skel);

    // Set-up ringbuffer timer
    my_env.timers[0].fd = bpf_map__fd(skel->maps.rb);
    my_env.timers[0].events = POLLIN;

    // Set up timer for sending data
    my_env.timers[1].fd = create_ms_timer(SEND_DATA_PERIOD);
    my_env.timers[1].events = POLLIN;

    // Create ring buffer
    struct ring_buffer* rb =
        ring_buffer__new(my_env.timers[0].fd, handle_event,
                         &my_env,  // This becomes 'ctx' in the handler
                         NULL);
    
    // Poll for events
    while (poll(my_env.timers, 2, -1) > 0) {
        // Poll ringbuffer for events
        // if (my_env.timers[0].revents & POLLIN)
        //     ring_buffer__consume(rb);

        // Communicate to the other engines
        if (my_env.timers[1].revents & POLLIN) {
            run(&my_env);

            // Clear timer
            uint64_t expirations;
            read(my_env.timers[1].fd, &expirations, sizeof(expirations));
        }
    }

    cleanup_socks(&my_env);
    close(my_env.timers[1].fd);
    return SUCCESS_CODE;
}