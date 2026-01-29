#include <bpf/libbpf.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "main.skel.h"
#include "../../util/util.h"
#include <bpf/bpf.h>
#include <sys/stat.h>
#include <dirent.h>
#include <ctype.h>
#include "uthash.h"
#include <sys/timerfd.h>
#include <poll.h>
#include <unistd.h>
#include <time.h>

//TODO: STOP DOING CUMMULATIVE FETCHING
//TODO: Add ocasional pid clean-up, this needs to be done for the hashmap and cgroups!
//TODO: Some code refactoring
//TODO: More error checking in main!
//TODO: Ignore kernel processes and other daemons like systemd

// A "set" holding paths marked as sensitive
typedef struct sens_path_entry_t {
    char path[128];
    UT_hash_handle hh;
} sens_path_entry_t;

// A struct holding an entry for a map with key - pid, value - daemon_proc_map_val_t
// TODO: Change name to represent that it's a daemon thing
typedef struct p_info_entry{
    pid_t pid;                    
    struct daemon_proc_map_val_t proc_info; 
    UT_hash_handle hh; 
} p_info_entry;

// Struct holding mostly stuff that would need to be global variables
// TODO: Keep only the file descriptors of the map instead of the skel
struct env {
    int trust_engine_sock_fd;
    int sandbox_sock_fd;

    struct main_bpf* skel;
    int ignore_pids_map_fd;
    int proc_info_map_fd; // Map from ebpf

    p_info_entry* p_info_map; // Userspace only map
    sens_path_entry_t* sens_path_set;
    struct pollfd timers[2]; // [0] is ringbuffer, [1] is the send timer
};


int create_ms_timer(int interval_ms) {
    int tfd = timerfd_create(CLOCK_MONOTONIC, 0);
    if (tfd < 0){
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
int load_sensitive_paths(sens_path_entry_t** sens_path_set, const char *filename) {
    FILE *fp = fopen(filename, "r");
    if (!fp) {
        perror("[ERROR]: load_sensitive_paths: Failed to open sensitive list");
        return FAIL_CODE;
    }

    char line[128];
    while (fgets(line, sizeof(line), fp)) {
        // Remove trailing newline
        line[strcspn(line, "\n")] = 0;
        printf("Loaded sensitive file: %s\n", line);

        struct sens_path_entry_t *entry = malloc(sizeof(sens_path_entry_t));
        strncpy(entry->path, line, sizeof(entry->path) - 1);
        entry->path[sizeof(entry->path) - 1] = '\0';
        
        // Add to HashSet
        HASH_ADD_STR(*sens_path_set, path, entry);
    }

    fclose(fp);
    return SUCCESS_CODE;
}

// Get the entry with key pid(and create it if needed)
p_info_entry* get_p_info_entry(p_info_entry** p_info_map, pid_t pid) {
    struct p_info_entry *entry;

    // Look for pid in map
    HASH_FIND_INT(*p_info_map, &pid, entry);

    if (entry == NULL) {
        // printf("[DEBUG]: CREATED NEW ENTRY\n");
        entry = malloc(sizeof(p_info_entry));
        entry->pid = pid;
        memset(&entry->proc_info, 0, sizeof(proc_info_t));
        HASH_ADD_INT(*p_info_map, pid, entry);
    }


    return entry;
}

int update_trust_score(const struct main_bpf* skel, pid_t pid, uint16_t score){
      
    // Update map with the process id
    int map_fd = bpf_map__fd(skel->maps.proc_info);
    int err = bpf_map_update_elem(map_fd, &pid, &score, BPF_ANY);
    if (err)
        perror("Failed to update trust score map");
    else
        printf("PID: %d, SCORE: %d\n", pid, score);
    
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
// Possible bug if the category/trust score is 0 it will be confused with SUCCESS_CODE
int send_metrics_to_trust(const struct env* e, const struct proc_info_t* proc_usage){
    struct proc_info_t proc_usage_net = proc_info_to_net(proc_usage);

    // Send the data to the trust engine
    if (send(e->trust_engine_sock_fd, &proc_usage_net, sizeof(struct proc_info_t), 0) < 0) {
        perror("Send to trust failed");
        return FAIL_CODE;
    }

    // Receive category from trust engine
    int category = FAIL_CODE;
    int bytes_recv = recv(e->trust_engine_sock_fd, &category, sizeof(category), 0);

    // Nothing to receive, early return
    if (bytes_recv <= 0 || category < 0)
        return SUCCESS_CODE;

    // Update bpf map
    category = ntohl(category);
    update_trust_score(e->skel, proc_usage->pid, category);

    return category;
}

int send_trust_score_to_sandbox(const struct env* e, const struct trust_score_map_entry* entry){
    struct trust_score_map_entry entry_ns = ts_entry_to_net(entry);
    if (send(e->sandbox_sock_fd, &entry_ns, sizeof(entry_ns), 0) < 0) {
        perror("Send to sandbox failed");
        return FAIL_CODE;
    }
    return SUCCESS_CODE;
}

// Checks if a path is sensitive
// Improvement: use a trie 
bool is_sens_path(sens_path_entry_t* sens_path_set, const char* path){
    sens_path_entry_t *sens_entry, *tmp;
    HASH_FIND_STR(sens_path_set, path, sens_entry);

    // unsigned int num_items = HASH_COUNT(sens_path_set);
    // printf("[DEBUG]: Hashset currently contains %u items.\n", num_items);

    // First look into set
    if (sens_entry){
        // printf("[DEBUG]: Found senstive path %s\n", sens_entry->path);
        return true;
    }
    
    // Check if the path starts with a sensitive directory
    HASH_ITER(hh, sens_path_set, sens_entry, tmp) {
        size_t len = strlen(sens_entry->path);
        // printf("[DEBUG]: Checking senstive path %s\n", sens_entry->path);
        if (strncmp(path, sens_entry->path, len) == 0)
            return true;
    }

    return false;
}

int handle_ev_openat(struct env* env, event_info_file_t* data){
    p_info_entry* entry = get_p_info_entry(&env->p_info_map, data->pid);

    entry->proc_info.openat_count++;
    entry->proc_info.senstive_file_acc_count += is_sens_path(env->sens_path_set, data->path);

    printf("[EVENT]: name: %s, PID: %d, PATH: %s\n", event_t_to_string(data->id), data->pid, data->path);

    return SUCCESS_CODE;
}

int handle_ev_unlinkat(struct env* env, event_info_file_t* data){
    p_info_entry* entry = get_p_info_entry(&env->p_info_map, data->pid);
    entry->proc_info.unlink_count++;
    
    printf("[EVENT]: name: %s, PID: %d, PATH: %s\n", event_t_to_string(data->id), data->pid, data->path);

    return SUCCESS_CODE;
}

//TODO: We could also track similar renames like going from file.txt to file_enc.txt, helps with ransomware
int handle_ev_renameat2(struct env* env, event_info_rename_t* data){
    p_info_entry* entry = get_p_info_entry(&env->p_info_map, data->pid);
    
    entry->proc_info.renameat_count++;
    entry->proc_info.senstive_file_acc_count += is_sens_path(env->sens_path_set, data->old_path);
    
    printf("[EVENT]: name: %s, PID: %d, OLD_PATH: %s, NEW_PATH: %p\n", event_t_to_string(data->id), data->pid, data->old_path, data->new_path);
    
    return SUCCESS_CODE;
}

int handle_ev_connect(struct env* env, net_event_t* data){
    p_info_entry* entry = get_p_info_entry(&env->p_info_map, data->pid);
    
    entry->proc_info.connect_count++;

    printf("[EVENT]: name: %s, PID: %d, ", event_t_to_string(data->id), data->pid);
    print_addr_unpacked(data->ip, data->port);
    
    return SUCCESS_CODE;
}

int handle_ev_accept(struct env* env, net_event_t* data){
    p_info_entry* entry = get_p_info_entry(&env->p_info_map, data->pid);
    
    entry->proc_info.accept_count++;

    printf("[EVENT]: name: %s, PID: %d\n", event_t_to_string(data->id), data->pid);
    // print_addr_unpacked(data->ip, data->port);
    
    return SUCCESS_CODE;
}

int handle_ev_clone(struct env* env, proc_event_t* data){
    p_info_entry* entry = get_p_info_entry(&env->p_info_map, data->pid);
    

    char* clone_type;
    if (data->is_thread){
        entry->proc_info.clone_th_count++;
        clone_type = "THREAD\0";
    }
    else{
        entry->proc_info.clone_proc_count++;
        clone_type = "PROC\0";
    }

    printf("[EVENT]: name: %s, PID: %d, CLONE_TYPE: %s\n", event_t_to_string(data->id), data->pid, clone_type);
    
    return SUCCESS_CODE;
}

int handle_ev_exec(struct env* env, proc_event_t* data){
    p_info_entry* entry = get_p_info_entry(&env->p_info_map, data->pid);
    
    entry->proc_info.exec_count++;

    printf("[EVENT]: name: %s, PID: %d\n", event_t_to_string(data->id), data->pid);
    
    return SUCCESS_CODE;
}

int handle_event(void* ctx, void* data, size_t data_sz) {
    struct env *e_ctx = (struct env*) ctx;
    event_t *e_type = (event_t*) data;
    switch (*e_type){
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
            printf("[WARN]: Unknown syscall %s\n", event_t_to_string(e_type[0]));
    }
    return SUCCESS_CODE;
}

int get_and_filter_pid(int ignore_map_fd, int sock_fd){
    // Receive pid from trust engine
    pid_t pid = 0;

    // Get trust engine pid
    int err = recv(sock_fd, &pid, sizeof(pid), 0);
    if (err < 0){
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

//TODO: Maybe get both values at the same time to avoid opening/closing the file repeatedly
//Or at least use get_value_from_file
uint64_t get_io_value(int pid, const char *field) {
    char path[256], line[256];
    uint64_t value = 0;
    snprintf(path, sizeof(path), "/proc/%d/io", pid);
    
    FILE *fp = fopen(path, "r");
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

int set_daemon_proc_metrics(pid_t pid, struct daemon_proc_map_val_t *metrics) {
    char path[256];

    // Get memory (RSS) from /proc/[pid]/status
    //TODO: There might be a diff file that contains the same info with faster access time!
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    metrics->mem = get_value_from_file(path, "VmRSS:");

    // Get CPU (utime + stime) from /proc/[pid]/stat
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE* fp = fopen(path, "r");
    if (fp) {
        unsigned long utime, stime;
        // We need fields 14 and 15. We skip the first 13 fields.
        if (fscanf(fp, "%*d %*s %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu", 
            &utime, &stime) == 2) {
            metrics->cpu = (utime + stime);
        }
        fclose(fp);
    }
    else{
        perror("get_proc_metrics: fopen on stat path");
    }

    // 3. Get I/O Read/Write
    metrics->io_read  = get_io_value(pid, "rchar");
    metrics->io_write = get_io_value(pid, "wchar");

    return SUCCESS_CODE;
}


int cleanup_socks(struct env* e){
    close(e->trust_engine_sock_fd);
    close(e->sandbox_sock_fd);
    return SUCCESS_CODE;
}

bool is_kernel_thread(int pid) {
    char path[256];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    
    FILE *fp = fopen(path, "r");
    if (!fp) return true; // If we can't open it, assume it's protected/kernel

    int first_char = fgetc(fp);
    fclose(fp);

    // If cmdline is empty (EOF), it's a kernel thread
    return (first_char == EOF);
}

int run_for_proc(const struct env* e, p_info_entry* daemon_map_entry){
    // Set process metrics from daemon, this updates the map as well
    set_daemon_proc_metrics(daemon_map_entry->pid, &daemon_map_entry->proc_info);

    // Set process metrics from bpf
    bpf_proc_map_val_t bpf_proc_info = {};
    bpf_map_lookup_elem(e->proc_info_map_fd, &daemon_map_entry->pid, &bpf_proc_info);
    
    // Merge them together
    proc_info_t proc_info;
    proc_info.pid = daemon_map_entry->pid;
    merge_daemon_and_bpf_metrics(&daemon_map_entry->proc_info, &bpf_proc_info, &proc_info);
    print_proc_met(&proc_info);

    // Send metrics and get trust score
    int trust_score = send_metrics_to_trust(e, &proc_info);

    // Send trust score to sandbox daemon
    if (trust_score > 0){
        struct trust_score_map_entry entry = {.pid = daemon_map_entry->pid, .score=trust_score};
        send_trust_score_to_sandbox(e, &entry);
    }

    return SUCCESS_CODE;
}

// Scans proc for userspace processes, reads their usage info, and talks with trust and sandbox
int run(struct env* e) {

    printf("Sending information about all processes...\n");
    printf("%-10s %-20s\n", "PID", "Status");
    printf("-------------------------------\n");

    p_info_entry *p_entry, *tmp;  

    // Add all the entries of the bpf map to the user space one
    pid_t pid, next_pid;
    while (bpf_map_get_next_key(e->proc_info_map_fd, &pid, &next_pid) == 0) {
        pid = next_pid;
        p_entry = get_p_info_entry(&e->p_info_map, pid);
    }

    // For each proc in our map, run
    HASH_ITER(hh, e->p_info_map, p_entry, tmp) {
        printf("%-10d (Userspace Target)\n", p_entry->pid);

        run_for_proc(e, p_entry);

        printf("--------------------------------\n\n");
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
    my_env.sens_path_set = NULL;
    
    if (load_sensitive_paths(&my_env.sens_path_set, SENS_FILES_PATH)){
        return FAIL_CODE;
    }

    // Filter daemon(this proc) pid and attach skel
    if (filter_pid(my_env.ignore_pids_map_fd, getpid()))
        return FAIL_CODE;

    // Filter trust engine pid
    if (get_and_filter_pid(my_env.ignore_pids_map_fd, my_env.trust_engine_sock_fd))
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
    struct ring_buffer* rb = ring_buffer__new(
        my_env.timers[0].fd,
        handle_event,
        &my_env,  // This becomes 'ctx' in the handler
        NULL
    );
    
    // Poll for events
    while (poll(my_env.timers, 2, -1) > 0){
        // Poll ringbuffer for events
        if (my_env.timers[0].revents & POLLIN)
            ring_buffer__consume(rb);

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