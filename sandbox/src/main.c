#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>

#define PARENT_CGROUP_PATH "/sys/fs/cgroup/sandbox_jail"
#define ROOT_CGROUP_PATH "/sys/fs/cgroup/cgroup.procs"

// Struct holding limits for a cgroup
struct cgroup_limits{
    size_t max_cpu_usage;
    size_t max_mem_usage;
    size_t max_pid_count;
};

int write_limit(char limit_str[], char limit_path[]){
    int fd = open(limit_path, O_WRONLY);
    if (fd < 0){
        char err_msg[100];
        sprintf(err_msg, "ERROR: write_limit: open on %s", limit_path);
        perror(err_msg);
        return -1;
    }

    write(fd, limit_str, strlen(limit_str));
    close(fd);

    printf("Wrote limit %s to %s\n", limit_str, limit_path);
    return 0;
}

// Writes limits to proc_group
int write_limits(const struct cgroup_limits* limits, char proc_cgroup[]){
    // Set CPU limit (eg: 5000 out of 100000 usec = 5% CPU)
    char cpu_limit_path[512], cpu_limit_str[50];
    sprintf(cpu_limit_path, "%s/cpu.max", proc_cgroup);
    sprintf(cpu_limit_str, "%zu 100000", limits->max_cpu_usage);
    if (write_limit(cpu_limit_str, cpu_limit_path))
        return -1;

    // Set memory limit (eg: 50MB)
    char mem_limit_path[512], mem_limit_str[20];
    sprintf(mem_limit_path, "%s/memory.high", proc_cgroup);
    sprintf(mem_limit_str, "%zuM", limits->max_mem_usage);
    if (write_limit(mem_limit_str, mem_limit_path))
        return -1;

    // Set pid count limit (eg: 10)
    char pid_limit_path[512], pid_limit_str[20];
    sprintf(pid_limit_path, "%s/pids.max", proc_cgroup);
    sprintf(pid_limit_str, "%zu", limits->max_pid_count);
    if (write_limit(pid_limit_str, pid_limit_path))
        return -1;
    
    return 0;
}

// TODO: Early return if process already has a cgroup
// TODO: Put all process that are part of the same process group in the same cgroup(we want to use the same cgroup for forked processes)
int throttle_process(int pid) {
    printf("Jail location: %s\n", PARENT_CGROUP_PATH);

    // Create a new dir for this process
    char proc_cgroup[256];
    sprintf(proc_cgroup, "%s/%d", PARENT_CGROUP_PATH, pid);
    if (mkdir(proc_cgroup, 0755) < 0 && errno != EEXIST){
        perror("throttle_process: mkdir on proc_cgroup");
        return -1;
    }
    printf("Create %s successfully!\n", proc_cgroup);

    // Write process pid to cgroups.procs
    char procs_path[512];
    sprintf(procs_path, "%s/cgroup.procs", proc_cgroup);
    int fd = open(procs_path, O_WRONLY);
    if (fd < 0){
        perror("throttle_process: open cgroup.procs");
        return -1;
    }
    dprintf(fd, "%d", pid);
    close(fd);
    printf("Opened %s successfully!\n", procs_path);

    // Set and write default limits to proc_group
    struct cgroup_limits limits = {.max_cpu_usage=5000, .max_mem_usage=50, .max_pid_count=10};
    int err = write_limits(&limits, proc_cgroup);

    return err;
}

int init_parent_cgroup(){
    // Create root cgroup
    if (mkdir(PARENT_CGROUP_PATH, 0755) < 0 && errno != EEXIST){
        perror("ERROR: mkdir on PARENT_CGROUP_PATH");
        return -1;
    }

    // Open subtree control
    char control_path[512];
    snprintf(control_path, sizeof(control_path), "%s/cgroup.subtree_control", PARENT_CGROUP_PATH);
    
    int fd = open(control_path, O_WRONLY);
    if (fd < 0) {
        perror("ERROR: init_parent_cgroup: open on control_path");
        return -1;
    }

    // Enable controllers for childer subgroups
    // TODO: Somehow link this to struct cgroup_limits
    char controllers_str[] = "+cpu +memory +pids";
    write(fd, controllers_str, strlen(controllers_str));
    close(fd);

    return 0;
}

int unthrottle_process(int pid){
    // Write pid to root cgroup
    int fd = open(ROOT_CGROUP_PATH, O_WRONLY);
    if (fd < 0) {
        perror("Failed to open root cgroup.procs");
        return - 1;
    }

    dprintf(fd, "%d", pid);
    close(fd);
    printf("PID %d has been moved back to the root cgroup.\n", pid);
    return 0;
    //TODO: Remove process cgroup directory if empty
    //TODO: If grouping processes perhaps give an option to unthrottle all of them at once!
}
int main(){
    init_parent_cgroup();

    pid_t pid = 12000;
    throttle_process(pid);
    unthrottle_process(pid);
}