# Security Analysis

## TOCTOU (Time-of-Check to Time-of-Use)

### Tracepoints vs LSM hooks

- Vulnerability: The monitor uses Tracepoints (tp/syscalls/sys_enter_openat) to extract file paths. Tracepoints fire at the entry of the syscall. The syscall arguments exist in userspace memory (for example the filename).

- Attack: An attacker can perform a "Double Fetch" attack: provide a "safe" path pointer to the syscall, and immediately after the BPF program reads it (but before the kernel opens it), swap the userspace memory to a "sensitive" path.

- Mitigation: For enforcement, always use the LSM hooks (like lsm/file_open) which operate on the resolved struct path or struct file inside kernel-controlled memory.

### Sandbox cgroups

- Vulnerability: When applying Layer 1, there is a time gap between when the sandbox daemon creates the cgroup path and when it writes the limits to it.

- The Attack: If an attacker can control a directory in the path, they could replace the cpu.max file with a symbolic link to a sensitive system file (e.g., /etc/shadow). The Sandbox Engine, running as root, will overwrite /etc/shadow with a string like "5000 100000", bricking the system's authentication.

- Mitigation: Use openat() with the O_NOFOLLOW flag to ensure symlinks are never followed

## Unauthenticated CLI Access

- Vulnerability: The daemon listens for CLI requests on a given port and ip without checking who is sending the request.

- Attack: An attacker could send a CLI_UNSANDBOX command for their own malicious process, effectively disabling the security restrictions imposed on it.

- Mitigation: Bind the CLI socket to AF_UNIX (Unix Domain Sockets) instead of AF_INET. This allows for the use of SO_PEERCRED to verify that only a specific administrative user is sending commands.

## Memory leaks

### Process cleanup

- Vulnerability: Process cleanup is not propagated to the sandbox to delete it's cgroup directory.

- Attack: A fork bomb would create a lot of such directories for pids that perhaps die fast. A valid process might be created and assigned a pid that belonged to one of those from the fork bomb, this means the process will be already in a sandbox when created. Besides this, it wastes disk storage.

- Mitigation: Propagate process cleanup from daemon to sandbox. Perhaps handle processes based on their group id instead of the process id to avoid creating a new cgroup for each child.