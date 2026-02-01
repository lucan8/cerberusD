#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <pthread.h>
#include "../../util/util.h"

// BOTH THROTTLE AND UNTHROTTLE ARE BASED ON THE IDEEA OF KEEPING EACH PROCESS
// IN A SEPARATE CGROUP A WAY BETTER IDEEA IS TO GROUP THEM BY PROCESS GROUP ID

// TODO: Automated tests for throttle and unthrottle

// Struct holding limits for a cgroup
struct cgroup_limits {
    size_t max_cpu_usage;
    size_t max_mem_usage;
    size_t max_pid_count;
};

int write_limit(char limit_str[], char limit_path[]) {
    int fd = open(limit_path, O_WRONLY);
    if (fd < 0) {
        char err_msg[100];
        sprintf(err_msg, "ERROR: write_limit: open on %s", limit_path);
        perror(err_msg);
        return FAIL_CODE;
    }

    write(fd, limit_str, strlen(limit_str));
    close(fd);

    // printf("Wrote limit %s to %s\n", limit_str, limit_path);
    return SUCCESS_CODE;
}

// Writes limits to proc_group
int write_limits(const struct cgroup_limits* limits, char proc_cgroup[]) {
    // Set CPU limit (eg: 5000 out of 100000 usec = 5% CPU)
    char cpu_limit_path[512], cpu_limit_str[50];
    sprintf(cpu_limit_path, "%s/cpu.max", proc_cgroup);
    sprintf(cpu_limit_str, "%zu 100000", limits->max_cpu_usage);
    if (write_limit(cpu_limit_str, cpu_limit_path)) return FAIL_CODE;

    // Set memory limit (eg: 50MB)
    char mem_limit_path[512], mem_limit_str[20];
    sprintf(mem_limit_path, "%s/memory.high", proc_cgroup);
    sprintf(mem_limit_str, "%zuM", limits->max_mem_usage);
    if (write_limit(mem_limit_str, mem_limit_path)) return FAIL_CODE;

    // Set pid count limit (eg: 10)
    char pid_limit_path[512], pid_limit_str[20];
    sprintf(pid_limit_path, "%s/pids.max", proc_cgroup);
    sprintf(pid_limit_str, "%zu", limits->max_pid_count);
    if (write_limit(pid_limit_str, pid_limit_path)) return FAIL_CODE;

    return SUCCESS_CODE;
}


// Creates directory for process in PARENT_CGROUP_PATH, populates arg
// proc_group_path with that path And writes the pid in the cgroups.procs file
int create_proc_cgroup(pid_t pid, char* proc_group_path) {
    // Create a new dir for this process
    sprintf(proc_group_path, "%s/%d", PARENT_CGROUP_PATH, pid);

    int err = mkdir(proc_group_path, 0755);
    if (err < 0) {
        if (errno != EEXIST) {
            perror("create_proc_cgroup: mkdir on proc_group_path");
            return FAIL_CODE;
        } else {
            printf("create_proc_cgroup: process %d already in cgroup", pid);
            return SUCCESS_CODE;
        }
    }
    printf("Created %s successfully!\n", proc_group_path);

    char proc_group_file[256];
    // Write pid in cgroups.procs
    sprintf(proc_group_file, "%s/cgroup.procs", proc_group_path);

    int fd = open(proc_group_file, O_WRONLY);
    if (fd < 0) {
        perror("create_proc_cgroup: open cgroup.procs");
        return FAIL_CODE;
    }

    printf("Opened %s successfully!\n", proc_group_file);

    // Write the pid to cgroups.procs
    dprintf(fd, "%d", pid);
    close(fd);

    return SUCCESS_CODE;
}

int enable_controllers(char* cgroup_path) {
    const char controllers_str[] = "+cpu +io +memory +pids";

    char control_path[512];
    snprintf(control_path, sizeof(control_path), "%s/cgroup.subtree_control",
             cgroup_path);

    // Open control file
    int fd = open(control_path, O_WRONLY);
    if (fd < 0) {
        perror("ERROR: enable_controllers: open on control_path");
        return FAIL_CODE;
    }

    // Write to control file
    if (write(fd, controllers_str, strlen(controllers_str)) < 0) {
        perror("enable_controllers: write");
        return FAIL_CODE;
    }

    close(fd);
    return SUCCESS_CODE;
}

// TODO: ERROR CHECKING
int init_parent_cgroup() {
    enable_controllers(ROOT_CGROUP_PATH);

    // Create root cgroup
    if (mkdir(PARENT_CGROUP_PATH, 0755) < 0 && errno != EEXIST) {
        perror("ERROR: mkdir on PARENT_CGROUP_PATH");
        return FAIL_CODE;
    }

    enable_controllers(PARENT_CGROUP_PATH);

    return SUCCESS_CODE;
}

int throttle_process(pid_t pid) {
    // printf("Jail location: %s\n", PARENT_CGROUP_PATH);

    // Create cgroup
    char proc_cgroup_path[512];
    int err = create_proc_cgroup(pid, proc_cgroup_path);
    if (err != SUCCESS_CODE) return err;

    // Set and write default limits to proc_group
    struct cgroup_limits limits = {
        .max_cpu_usage = 5000, .max_mem_usage = 50, .max_pid_count = 10};
    err = write_limits(&limits, proc_cgroup_path);

    return err;
}

int unthrottle_process(int pid) {
    char cgroup_file[512];
    sprintf(cgroup_file, "%s/cgroup.procs", ROOT_CGROUP_PATH);
    // Write pid to root cgroup
    int fd = open(cgroup_file, O_WRONLY);
    if (fd < 0) {
        perror("Failed to open root cgroup.procs");
        return -1;
    }

    dprintf(fd, "%d", pid);
    close(fd);
    printf("PID %d has been moved back to the root cgroup.\n", pid);

    // Delete the process cgroup directory if cgroups.procs is empty
    char proc_cgroup_path[256], proc_cgroup_file_path[256];
    sprintf(proc_cgroup_path, "%s/%d", PARENT_CGROUP_PATH, pid);
    sprintf(proc_cgroup_file_path, "%s/cgroup.procs", proc_cgroup_path);

    if (is_file_empty(proc_cgroup_file_path)) rmdir(proc_cgroup_path);

    printf("Removed %s successfully!\n", proc_cgroup_path);
    return SUCCESS_CODE;
}

int send_pid_for_filter(int sock_fd, pid_t pid) {
    printf("Sandbox engine PID: %d\n", pid);

    // Convert to network encoding
    pid = htonl(pid);

    // Send pid to main daemon
    int err = send(sock_fd, &pid, sizeof(pid), 0);
    if (err < 0) {
        perror("send_pid_for_filter: send pid");
        return FAIL_CODE;
    }

    // Receive response from main daemon
    int resp = SUCCESS_CODE;
    int bytes_recv = recv(sock_fd, &resp, sizeof(resp), 0);

    // Recv failed
    if (bytes_recv < 0) {
        perror("send_pid_for_filter: recv response");
        return FAIL_CODE;
    }

    resp = ntohl(resp);
    // Main daemon failed
    if (resp != SUCCESS_CODE)
        fprintf(stderr,
                "send_pid_for_filter: error code from main daemon: %d\n", resp);

    return resp;
}

// Calls unthrottle on all valid pid entries of root_dir
int cleanup(char* root_dir) {
    DIR* dir = opendir(root_dir);
    if (dir == NULL) {
        perror("cleanup: opendir");
        return FAIL_CODE;
    }

    struct dirent* entry;

    while ((entry = readdir(dir)) != NULL) {
        // Skip the current (.) and parent (..) directory entries
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char* endptr;
        errno = 0;  // To distinguish success/failure after call

        // Convert string to long
        long pid_long = strtol(entry->d_name, &endptr, 10);
        if (errno == ERANGE || *endptr != '\0' || endptr == entry->d_name)
            continue;  // Not a valid PID directory (e.g., "self", "net", "sys")

        pid_t pid = (pid_t)pid_long;

        unthrottle_process(pid);
    }

    closedir(dir);
    return SUCCESS_CODE;
}

void* handle_cli_event(void* data){
    // Inititalize server
    int server_fd = init_server(COMM_ADDR, SANDBOX_CLI_PORT);
    if (server_fd < 0) return NULL;

    printf("[INFO]: Listening for cli queries\n");
    struct sockaddr_in address;
    int addrlen = sizeof(address);

    // Listen for new connections
    while (1) {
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
            case CLI_UNSANDBOX:
                unthrottle_process(cli_query.pid);
                break;
            default:
                printf("[WARN]: handle_cli_queries: unknown cli command: %d\n",
                       cli_query.cmd);
        }
        close(conn_fd);
    }
}

int main() {
    if (init_parent_cgroup() < 0) return FAIL_CODE;

    int sock_fd = init_server_with_accept(COMM_ADDR, SANDBOX_PORT);
    if (sock_fd < 0) return FAIL_CODE;

    if (send_pid_for_filter(sock_fd, getpid())) return FAIL_CODE;

    printf("Pid ignored successfully!\n");
    
    
    // Create thread for cli
    pthread_t thread;
    if (pthread_create(&thread, NULL, handle_cli_event, NULL)){
        perror("main: pthread_create");
        return FAIL_CODE;
    }

    printf("Waiting for messages from main daemon...\n");

    size_t layer1_thr = 125;
    while (1) {
        // Get pid and trust score from main daemon
        struct proc_trust_score_t entry;
        if (recv(sock_fd, &entry, sizeof(entry), 0) <= 0) {
            perror("Receive main daemon failed");
            cleanup(PARENT_CGROUP_PATH);
            return FAIL_CODE;
        }

        entry = ts_entry_from_net(&entry);
        printf("Received PID: %d, SCORE: %d\n", entry.pid, entry.score);
        
        // Check if the process has a cgroup
        char proc_cgroup_path[512];
        sprintf(proc_cgroup_path, "%s/%d", PARENT_CGROUP_PATH, entry.pid);

        uint8_t is_sandboxed = directory_exists(proc_cgroup_path);
        if (send(sock_fd, &is_sandboxed, sizeof(uint8_t), 0) < 0){
            perror("[WARN]: main: send");
        }

        // Above first threshold, throttle (also unthrottle in dev stage)
        if (entry.score > layer1_thr) {
            printf("Applying layer1 protection to PID %d...\n", entry.pid);

            throttle_process(entry.pid);
            // unthrottle_process(entry.pid);
            printf("\n------------------------\n");
        }
    }
    int err = pthread_join(thread, NULL);
    if (err) {
        perror("main: pthread_join");
    }

    cleanup(PARENT_CGROUP_PATH);
    return SUCCESS_CODE;
}