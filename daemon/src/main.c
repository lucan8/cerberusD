#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <dirent.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "../../util/util.h"
#include "main.skel.h"
#include "uthash.h"

// TODO: Add ocasional pid clean-up, this needs to be done for the hashmap and
// cgroups!
// TODO: Ignore kernel processes and other daemons like systemd

// A struct holding an entry for a map with key - pid, value -
// daemon_proc_map_val_t
typedef struct daemon_p_info_entry {
    pid_t pid;
    daemon_proc_map_val_t proc_info;
    UT_hash_handle hh;
} daemon_p_info_entry;

// Struct holding mostly stuff that would need to be global variables
// TODO: Keep only the file descriptors of the map instead of the skel
typedef struct env_t {
    int trust_engine_sock_fd;
    int sandbox_sock_fd;
    int ignore_pids_map_fd;
    int trust_score_map_fd;

    int proc_info_map_fd;  // Map from ebpf

    daemon_p_info_entry* p_info_map;  // Userspace only map
    struct pollfd timers[2];  // [0] is ringbuffer, [1] is the send timer
} env_t;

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

int update_trust_score(int trust_score_fd, pid_t pid, trust_score_t* score) {
    // TODO: Check that it is in the user space map(cause the proc might be
    // already dead)

    // Update the bpf map
    int err = bpf_map_update_elem(trust_score_fd, &pid, score, BPF_ANY);
    if (err)
        perror("[ERROR]: update_trust_score: bpf_map_update_elem");
    else
        printf("[DEBUG]: PID: %d, SCORE: %d, IS_SANDBOXED: %d\n", pid, score->score, score->is_sandboxed);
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
int send_metrics_to_trust(const env_t* e,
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

    return category;
}

// Stores the result of the discussion in is_sandboxed
// Returns the error code
int send_trust_score_to_sandbox(const env_t* e,
                                const struct proc_trust_score_t* entry,
                                uint8_t* is_sandboxed) {
    // Send trust score to sandbox
    struct proc_trust_score_t entry_ns = ts_entry_to_net(entry);
    if (send(e->sandbox_sock_fd, &entry_ns, sizeof(entry_ns), 0) < 0) {
        perror("[ERROD]: send_trust_score_to_sandbox: send");
        return FAIL_CODE;
    }
    
    // Recv binary response based on whether the process was sandboxed
    if (recv(e->sandbox_sock_fd, is_sandboxed, sizeof(uint8_t), 0) < 0){
        perror("[ERROR] send_trust_score_to_sandbox: recv");
        return FAIL_CODE;
    }

    return SUCCESS_CODE;
}

int handle_ev_openat(env_t* env, open_unlink_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d, PATH: %s\n",
           event_t_to_string(data->id), data->pid, data->path);

    return SUCCESS_CODE;
}

int handle_ev_unlinkat(env_t* env, open_unlink_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d, PATH: %s\n",
           event_t_to_string(data->id), data->pid, data->path);

    return SUCCESS_CODE;
}

// TODO: We could also track similar renames like going from file.txt to
// file_enc.txt, helps with ransomware
int handle_ev_renameat2(env_t* env, rename_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d, OLD_PATH: %s, NEW_PATH: %p\n",
           event_t_to_string(data->id), data->pid, data->old_path,
           data->new_path);
    return SUCCESS_CODE;
}

int handle_ev_connect(env_t* env, net_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d, ", event_t_to_string(data->id),
           data->pid);
    print_addr_unpacked(data->ip, data->port);
    return SUCCESS_CODE;
}

int handle_ev_accept(env_t* env, net_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d\n", event_t_to_string(data->id),
           data->pid);
    // print_addr_unpacked(data->ip, data->port);
    return SUCCESS_CODE;
}

int handle_ev_clone(env_t* env, proc_event_t* data) {
    char* clone_type;
    if (data->is_thread)
        clone_type = "THREAD";
    else
        clone_type = "PROC";

    printf("[EVENT]: name: %s, PID: %d, CLONE_TYPE: %s\n",
           event_t_to_string(data->id), data->pid, clone_type);
    return SUCCESS_CODE;
}

int handle_ev_exec(env_t* env, proc_event_t* data) {
    printf("[EVENT]: name: %s, PID: %d\n", event_t_to_string(data->id),
           data->pid);
    return SUCCESS_CODE;
}

int handle_ev_exit(env_t* env, proc_event_t* data) {
    daemon_p_info_entry *entry;
    HASH_FIND_INT(env->p_info_map, &(data->pid), entry);
    if (entry) {
        HASH_DEL(env->p_info_map, entry);
        free(entry);
    }
    bpf_map_delete_elem(env->proc_info_map_fd, &(data->pid));
    bpf_map_delete_elem(env->trust_score_map_fd, &(data->pid));
    return SUCCESS_CODE;
}
int handle_event(void* ctx, void* data, size_t data_sz) {
    env_t* e_ctx = (env_t*)ctx;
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
        case SYSCALL_EXIT:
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

int cleanup_socks(env_t* e) {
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

int talk_to_trust_and_sandbox(const env_t* e, const proc_info_t* proc_info) {
    // Send metrics and get trust score
    uint16_t trust_score = send_metrics_to_trust(e, proc_info);

    // Send trust score to sandbox daemon
    if (trust_score >= 0) {
        struct proc_trust_score_t entry = {.pid = proc_info->pid,
                                           .score = trust_score};
        trust_score_t trust_score_ext = {.score=trust_score, .is_sandboxed=0};
        
        send_trust_score_to_sandbox(e, &entry, &trust_score_ext.is_sandboxed);

        update_trust_score(e->trust_score_map_fd, proc_info->pid, &trust_score_ext);
    }

    return SUCCESS_CODE;
}

// Scans proc for userspace processes, reads their usage info, and talks with
// trust and sandbox
int run(env_t* e) {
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

// Gets the map's number of max entries
uint32_t get_max_entries_by_fd(int map_fd) {
    struct bpf_map_info info = {};
    uint32_t info_len = sizeof(info);

    // Query the kernel for metadata about the object behind this FD
    int err = bpf_obj_get_info_by_fd(map_fd, &info, &info_len);
    if (err) {
        perror("[WARN]: get_max_entries_by_fd: bpf_obj_get_info_by_fd");
        return 0;
    }

    return info.max_entries;
}

// Reads up to "len" bytes from /proc/[pid]/cmdline into "buf"
// On failure, buf remains unchanged and FAIL_CODE is returned
int get_proc_cmd(pid_t pid, char* buf, size_t len) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);

    FILE* f = fopen(path, "r");
    if (f) {
        size_t n = fread(buf, 1, len - 1, f);
        if (n > 0) {
            buf[n] = '\0';
            // cmdline separates args with \0; replace them with spaces for
            // readability
            for (size_t i = 0; i < n - 1; i++)
                if (buf[i] == '\0') buf[i] = ' ';
        }
        fclose(f);
    } else {
        buf[0] = '\0';
        perror("[WARN]: get_proc_cmd: fopen");
        return FAIL_CODE;
    }

    return SUCCESS_CODE;
}

// Send buffer via socket_fd
int send_batch_vectored_cli(int socket_fd, vector_cli_proc_info_t* buffer) {
    const char vec_count = 2;

    // Define the "vectors"
    struct iovec iov[vec_count];

    // Header (only contains the number of elements)
    iov[0].iov_base = &buffer->size;
    iov[0].iov_len = sizeof(buffer->size);

    // The payload (the actual array of cli_proc_info_t)
    iov[1].iov_base = buffer->data;
    iov[1].iov_len = buffer->size * sizeof(cli_proc_info_t);

    // Send both in one syscall
    ssize_t n = writev(socket_fd, iov, vec_count);

    if (n < 0) {
        perror("send_batch_vectored: writev failed");
        return FAIL_CODE;
    }

    return SUCCESS_CODE;
}

// Iterates over the trust score map and stores each entry in an dynamically
// allocated buffer (with extra info for cli) The returned buffer is the
// caller's responsability to free
vector_cli_proc_info_t get_cli_proc_info_vec(int trust_score_map_fd) {
    // Get max entries for the map
    uint32_t max_entries = get_max_entries_by_fd(trust_score_map_fd);

    // Set default value if it failed
    if (max_entries == 0) max_entries = 2000;

    // Vector with all information about procs that will be sent to cli
    vector_cli_proc_info_t buffer = {
        .size = 0, .data = malloc(sizeof(cli_proc_info_t) * max_entries)};

    if (buffer.data == NULL) {
        perror("get_cli_proc_info_vec: malloc");
        return buffer;
    }

    // Needed to iterate over map
    pid_t lookup_key, next_key;
    void* cur_key = NULL;

    trust_score_t trust_score;

    // Iterate over each element and "add" it to the array
    while (bpf_map_get_next_key(trust_score_map_fd, cur_key, &next_key) == 0) {
        if (bpf_map_lookup_elem(trust_score_map_fd, &next_key, &trust_score) ==
            0) {
            if (trust_score.is_sandboxed){
                cli_proc_info_t cli_proc_info = {.trust_score = trust_score.score,
                                                .pid = next_key};
                get_proc_cmd(next_key, cli_proc_info.cmd, MAX_PROC_CMD_SIZE);
                buffer.data[buffer.size++] = cli_proc_info;

                print_cli_proc_info(&cli_proc_info);
                printf("-------------------------------\n");
            }
        }
        lookup_key = next_key;
        cur_key = &lookup_key;
    }

    if (errno != ENOENT) {
        fprintf(stderr, "get_cli_proc_info_vec: Error iterating map: %s\n",
                strerror(errno));
    }

    return buffer;
}

// Reads the trust_score bpf map and sends the "sandboxed" processes to the the
// cli
int handle_get_sandboxed(int trust_score_map_fd, int conn_fd) {
    vector_cli_proc_info_t buffer = get_cli_proc_info_vec(trust_score_map_fd);
    int err = send_batch_vectored_cli(conn_fd, &buffer);

    cleanup_cli_vec(&buffer);

    return err;
}

// Redirects the query to the sandbox
int handle_unsandbox(const cli_query_t* query) {
    int socket_fd = init_socket(COMM_ADDR, SANDBOX_CLI_PORT);
    if (socket_fd < 0)
        return FAIL_CODE;
    
    int bytes_sent = send(socket_fd, query, sizeof(query), 0);
    if (bytes_sent < 0){
        perror("[WARN]: handle_unsandbox: send");
        return FAIL_CODE;
    }

    return SUCCESS_CODE;
}

void* handle_cli_queries(void* args) {
    env_t* e = args;

    // Inititalize server
    int server_fd = init_server(COMM_ADDR, CLI_PORT);
    if (server_fd < 0) return NULL;

    printf("[INFO]: Listening for cli queries\n");
    struct sockaddr_in address;
    int addrlen = sizeof(address);

    // Listen for new connections
    while (true) {
        int conn_fd =
            accept(server_fd, (struct sockaddr*)&address, (socklen_t*)&addrlen);
        if (conn_fd < 0) {
            perror("[WARN]: handle_cli_queries: accept");
            continue;
        }
        printf("[INFO] Accepted new connection: ");
        print_addr_packed(&address);

        // Listen for queries
        cli_query_t cli_query;
        int bytes_recv = recv(conn_fd, &cli_query, sizeof(cli_query), 0);
        if (bytes_recv < 0) {
            perror("[WARN]: handle_cli_queries: recv");
            close(conn_fd);
            continue;
        }

        printf("[INFO]: Recv new query: %d\n", cli_query.cmd);

        // Interpret query
        switch (cli_query.cmd) {
            case CLI_GET_SANDBOXED:
                handle_get_sandboxed(e->trust_score_map_fd, conn_fd);
                break;
            case CLI_UNSANDBOX:
                handle_unsandbox(&cli_query);
                break;
            default:
                printf("[WARN]: handle_cli_queries: unknown cli command: %d\n",
                       cli_query.cmd);
        }

        close(conn_fd);
    }

    close(server_fd);
}

int main() {
    env_t my_env;

    // Setup sockets for trust engine and sandbox
    my_env.trust_engine_sock_fd = init_socket(COMM_ADDR, TRUST_PORT);
    my_env.sandbox_sock_fd = init_socket(COMM_ADDR, SANDBOX_PORT);

    if (my_env.trust_engine_sock_fd < 0 || my_env.sandbox_sock_fd < 0)
        return FAIL_CODE;

    // Load the skel
    struct main_bpf* skel = main_bpf__open_and_load();
    my_env.ignore_pids_map_fd = bpf_map__fd(skel->maps.ignored_pids);
    my_env.proc_info_map_fd = bpf_map__fd(skel->maps.proc_info);
    my_env.trust_score_map_fd = bpf_map__fd(skel->maps.trust_scores);
    my_env.p_info_map = NULL;

    // Filter daemon(this proc) pid and attach skel
    if (filter_pid(my_env.ignore_pids_map_fd, getpid())) return FAIL_CODE;

    // Filter trust engine pid
    if (get_and_filter_pid(my_env.ignore_pids_map_fd,
                           my_env.trust_engine_sock_fd))
        return FAIL_CODE;

    // Filter sandbox engine pid
    if (get_and_filter_pid(my_env.ignore_pids_map_fd, my_env.sandbox_sock_fd))
        return FAIL_CODE;

    main_bpf__attach(skel);

    // Set-up ringbuffer timer
    my_env.timers[0].fd = bpf_map__fd(skel->maps.rb);
    my_env.timers[0].events = POLLIN;

    // Set up timer for sending data
    my_env.timers[1].fd = create_ms_timer(SEND_DATA_PERIOD_MS);
    my_env.timers[1].events = POLLIN;

    ring_buffer__new(my_env.timers[0].fd, handle_event,
                     &my_env,  // This becomes 'ctx' in the handler
                     NULL);

    // Create thread for cli discussion
    pthread_t thread;
    if (pthread_create(&thread, NULL, handle_cli_queries, &my_env)){
        perror("main: pthread_create");
        return FAIL_CODE;
    }

    // Poll for events
    while (poll(my_env.timers, 2, -1) > 0) {
        // Communicate to the other engines
        if (my_env.timers[1].revents & POLLIN) {
            run(&my_env);

            // Clear timer
            uint64_t expirations;
            read(my_env.timers[1].fd, &expirations, sizeof(expirations));
        }
    }

    int err = pthread_join(thread, NULL);
    if (err) {
        perror("main: pthread_join");
    }

    cleanup_socks(&my_env);
    close(my_env.timers[1].fd);

    return err;
}
