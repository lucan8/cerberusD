#include <bpf/libbpf.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "main.skel.h"
#include "../../util/util.h"
#include <bpf/bpf.h>
#include <sys/stat.h>
#include <dirent.h>
#include <ctype.h>

//TODO: More error checking in main!
//TODO: Recv should perhaps be unblocking
// This holds the extra arguments that are passed to handle_event
struct env {
    int trust_engine_sock_fd;
    int sandbox_sock_fd;
    struct main_bpf* skel;
    int ignore_pids_map_fd;
};

int update_trust_score(const struct main_bpf* skel, pid_t pid, uint16_t score){
      
    // Update map with the process id
    int map_fd = bpf_map__fd(skel->maps.trust_scores);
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
    // TODO: Convert to network byte encoding before sending
    printf("%lu\n", sizeof(struct proc_info_t));
    // Send the data to the trust engine
    if (send(e->trust_engine_sock_fd, proc_usage, sizeof(struct proc_info_t), 0) < 0) {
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

int handle_event(void* ctx, void* data, size_t data_sz) {
    struct env *e_ctx = ctx;
    struct event_t* e = data;

    printf("[EVENT]: (Name: %s) PID %d call syscall %s\n", 
        e->cmd, e->pid, syscall_x86_to_string(e->syscall_id));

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

int set_proc_metrics(int pid, struct proc_info_t *metrics) {
    char path[256];
    
    metrics->pid = pid;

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

int run_for_proc(const struct env* e, pid_t pid){
    // Get process metrics
    struct proc_info_t proc_usage;
    set_proc_metrics(pid, &proc_usage);
    print_proc_met(&proc_usage);

    // Send metrics and get trust score
    int trust_score = send_metrics_to_trust(e, &proc_usage);

    // Send trust score to sandbox daemon
    if (trust_score > 0){
        struct trust_score_map_entry entry = {.pid = pid, .score=trust_score};
        send_trust_score_to_sandbox(e, &entry);
    }

    return SUCCESS_CODE;
}

// Scans proc for userspace processes, reads their usage info, and talks with trust and sandbox
int run(const struct env* e) {
    DIR *dir = opendir("/proc");
    struct dirent *entry;

    if (!dir) {
        perror("scan_proc_for_userspace_pids: opendir /proc");
        return FAIL_CODE;
    }

    printf("Scanning for active userspace processes...\n");
    printf("%-10s %-20s\n", "PID", "Status");
    printf("-------------------------------\n");

    while ((entry = readdir(dir)) != NULL) {
        // Skip entries that aren't numeric (like /proc/cpuinfo)
        if (!isdigit(entry->d_name[0])) continue;

        int pid = atoi(entry->d_name);
        
        // Skip in ingore_pids map
        //TODO: NICER CODE AND ERROR CHECKING
        int value;
        int res = bpf_map_lookup_elem(e->ignore_pids_map_fd, &pid, &value);
        if (res == 0)
            continue;

        // Skip if it's a kernel thread
        // TODO: Add kernel processes to ignored pids!
        if (is_kernel_thread(pid)) continue;

        // If we made it here, it's a valid userspace process
        printf("%-10d (Userspace Target)\n", pid);

        run_for_proc(e, pid);
    }

    closedir(dir);
    return SUCCESS_CODE;
}


int main() {
    struct env my_env;

    // Setup sockets for trust engine and sandbox
    my_env.trust_engine_sock_fd = init_socket("127.0.0.1", 9301);
    my_env.sandbox_sock_fd = init_socket("127.0.0.1", 9302);

    if (my_env.trust_engine_sock_fd < 0 || my_env.sandbox_sock_fd < 0) 
        return FAIL_CODE;

    
    // Load the skel
    struct main_bpf* skel = main_bpf__open_and_load();
    my_env.skel = skel;
    my_env.ignore_pids_map_fd = bpf_map__fd(skel->maps.ignored_pids);

    // Filter daemon(this proc) pid and attach skel
    filter_pid(my_env.ignore_pids_map_fd, getpid());

    // Filter trust engine pid
    get_and_filter_pid(my_env.ignore_pids_map_fd, my_env.trust_engine_sock_fd);

    // Filter sandbox engine pid
    get_and_filter_pid(my_env.ignore_pids_map_fd, my_env.sandbox_sock_fd);

    // Attack skel
    main_bpf__attach(skel);

    // Create ring buffer
    // struct ring_buffer* rb = ring_buffer__new(
    //     bpf_map__fd(skel->maps.rb),
    //     handle_event,
    //     &my_env,  // This becomes 'ctx' in the handler
    //     NULL
    // );

    while (true){
        run_for_proc(&my_env, 6097);
        sleep(SEND_DATA_FREQ);
    }

    cleanup_socks(&my_env);
    
    return SUCCESS_CODE;
}