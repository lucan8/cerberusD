#pragma once

// x86_64 syscall table:
typedef enum SYSCALL_x86 {
    SYSCALL_READ = 0,
    SYSCALL_WRITE = 1,
    SYSCALL_OPEN = 2,
    SYSCALL_CLOSE = 3,
    SYSCALL_STAT = 4,
    SYSCALL_FSTAT = 5,
    SYSCALL_LSTAT = 6,
    SYSCALL_POLL = 7,
    SYSCALL_LSEEK = 8,
    SYSCALL_MMAP = 9,
    SYSCALL_MPROTECT = 10,
    SYSCALL_MUNMAP = 11,
    SYSCALL_BRK = 12,
    SYSCALL_RT_SIGACTION = 13,
    SYSCALL_RT_SIGPROCMASK = 14,
    SYSCALL_RT_SIGRETURN = 15,
    SYSCALL_IOCTL = 16,
    SYSCALL_PREAD = 17,
    SYSCALL_PWRITE = 18,
    SYSCALL_READV = 19,
    SYSCALL_WRITEV = 20,
    SYSCALL_ACCESS = 21,
    SYSCALL_PIPE = 22,
    SYSCALL_SELECT = 23,
    SYSCALL_SCHED_YIELD = 24,
    SYSCALL_MREMAP = 25,
    SYSCALL_MSYNC = 26,
    SYSCALL_MINCORE = 27,
    SYSCALL_MADVISE = 28,
    SYSCALL_SHMGET = 29,
    SYSCALL_SHMAT = 30,
    SYSCALL_SHMCTL = 31,
    SYSCALL_DUP = 32,
    SYSCALL_DUP2 = 33,
    SYSCALL_PAUSE = 34,
    SYSCALL_NANOSLEEP = 35,
    SYSCALL_GETITIMER = 36,
    SYSCALL_ALARM = 37,
    SYSCALL_SETITIMER = 38,
    SYSCALL_GETPID = 39,
    SYSCALL_SENDFILE = 40,
    SYSCALL_SOCKET = 41,
    SYSCALL_CONNECT = 42,
    SYSCALL_ACCEPT = 43,
    SYSCALL_SENDTO = 44,
    SYSCALL_RECVFROM = 45,
    SYSCALL_SENDMSG = 46,
    SYSCALL_RECVMSG = 47,
    SYSCALL_SHUTDOWN = 48,
    SYSCALL_BIND = 49,
    SYSCALL_LISTEN = 50,
    SYSCALL_GETSOCKNAME = 51,
    SYSCALL_GETPEERNAME = 52,
    SYSCALL_SOCKETPAIR = 53,
    SYSCALL_SETSOCKOPT = 54,
    SYSCALL_GETSOCKOPT = 55,
    SYSCALL_CLONE = 56,
    SYSCALL_FORK = 57,
    SYSCALL_VFORK = 58,
    SYSCALL_EXECVE = 59,
    SYSCALL_EXIT = 60,
    SYSCALL_WAIT4 = 61,
    SYSCALL_KILL = 62,
    SYSCALL_UNAME = 63,
    SYSCALL_SEMGET = 64,
    SYSCALL_SEMOP = 65,
    SYSCALL_SEMCTL = 66,
    SYSCALL_SHMDT = 67,
    SYSCALL_MSGGET = 68,
    SYSCALL_MSGSND = 69,
    SYSCALL_MSGRCV = 70,
    SYSCALL_MSGCTL = 71,
    SYSCALL_FCNTL = 72,
    SYSCALL_FLOCK = 73,
    SYSCALL_FSYNC = 74,
    SYSCALL_FDATASYNC = 75,
    SYSCALL_TRUNCATE = 76,
    SYSCALL_FTRUNCATE = 77,
    SYSCALL_GETDENTS = 78,
    SYSCALL_GETCWD = 79,
    SYSCALL_CHDIR = 80,
    SYSCALL_FCHDIR = 81,
    SYSCALL_RENAME = 82,
    SYSCALL_MKDIR = 83,
    SYSCALL_RMDIR = 84,
    SYSCALL_CREAT = 85,
    SYSCALL_LINK = 86,
    SYSCALL_UNLINK = 87,
    SYSCALL_SYMLINK = 88,
    SYSCALL_READLINK = 89,
    SYSCALL_CHMOD = 90,
    SYSCALL_FCHMOD = 91,
    SYSCALL_CHOWN = 92,
    SYSCALL_FCHOWN = 93,
    SYSCALL_LCHOWN = 94,
    SYSCALL_UMASK = 95,
    SYSCALL_GETTIMEOFDAY = 96,
    SYSCALL_GETRLIMIT = 97,
    SYSCALL_GETRUSAGE = 98,
    SYSCALL_SYSINFO = 99,
    SYSCALL_TIMES = 100,
    SYSCALL_PTRACE = 101,
    SYSCALL_GETUID = 102,
    SYSCALL_SYSLOG = 103,
    SYSCALL_GETGID = 104,
    SYSCALL_SETUID = 105,
    SYSCALL_SETGID = 106,
    SYSCALL_GETEUID = 107,
    SYSCALL_GETEGID = 108,
    SYSCALL_SETPGID = 109,
    SYSCALL_GETPPID = 110,
    SYSCALL_GETPGRP = 111,
    SYSCALL_SETSID = 112,
    SYSCALL_SETREUID = 113,
    SYSCALL_SETREGID = 114,
    SYSCALL_GETGROUPS = 115,
    SYSCALL_SETGROUPS = 116,
    SYSCALL_SETRESUID = 117,
    SYSCALL_GETRESUID = 118,
    SYSCALL_SETRESGID = 119,
    SYSCALL_GETRESGID = 120,
    SYSCALL_GETPGID = 121,
    SYSCALL_SETFSUID = 122,
    SYSCALL_SETFSGID = 123,
    SYSCALL_GETSID = 124,
    SYSCALL_CAPGET = 125,
    SYSCALL_CAPSET = 126,
    SYSCALL_RT_SIGPENDING = 127,
    SYSCALL_RT_SIGTIMEDWAIT = 128,
    SYSCALL_RT_SIGQUEUEINFO = 129,
    SYSCALL_RT_SIGSUSPEND = 130,
    SYSCALL_SIGALTSTACK = 131,
    SYSCALL_UTIME = 132,
    SYSCALL_MKNOD = 133,
    SYSCALL_USELIB = 134,
    SYSCALL_PERSONALITY = 135,
    SYSCALL_USTAT = 136,
    SYSCALL_STATFS = 137,
    SYSCALL_FSTATFS = 138,
    SYSCALL_SYSFS = 139,
    SYSCALL_GETPRIORITY = 140,
    SYSCALL_SETPRIORITY = 141,
    SYSCALL_SCHED_SETPARAM = 142,
    SYSCALL_SCHED_GETPARAM = 143,
    SYSCALL_SCHED_SETSCHEDULER = 144,
    SYSCALL_SCHED_GETSCHEDULER = 145,
    SYSCALL_SCHED_GET_PRIORITY_MAX = 146,
    SYSCALL_SCHED_GET_PRIORITY_MIN = 147,
    SYSCALL_SCHED_RR_GET_INTERVAL = 148,
    SYSCALL_MLOCK = 149,
    SYSCALL_MUNLOCK = 150,
    SYSCALL_MLOCKALL = 151,
    SYSCALL_MUNLOCKALL = 152,
    SYSCALL_VHANGUP = 153,
    SYSCALL_MODIFY_LDT = 154,
    SYSCALL_PIVOT_ROOT = 155,
    SYSCALL__SYSCTL = 156,
    SYSCALL_PRCTL = 157,
    SYSCALL_ARCH_PRCTL = 158,
    SYSCALL_ADJTIMEX = 159,
    SYSCALL_SETRLIMIT = 160,
    SYSCALL_CHROOT = 161,
    SYSCALL_SYNC = 162,
    SYSCALL_ACCT = 163,
    SYSCALL_SETTIMEOFDAY = 164,
    SYSCALL_MOUNT = 165,
    SYSCALL_UMOUNT2 = 166,
    SYSCALL_SWAPON = 167,
    SYSCALL_SWAPOFF = 168,
    SYSCALL_REBOOT = 169,
    SYSCALL_SETHOSTNAME = 170,
    SYSCALL_SETDOMAINNAME = 171,
    SYSCALL_IOPL = 172,
    SYSCALL_IOPERM = 173,
    SYSCALL_CREATE_MODULE = 174,
    SYSCALL_INIT_MODULE = 175,
    SYSCALL_DELETE_MODULE = 176,
    SYSCALL_GET_KERNEL_SYMS = 177,
    SYSCALL_QUERY_MODULE = 178,
    SYSCALL_QUOTACTL = 179,
    SYSCALL_NFSSERVCTL = 180,
    SYSCALL_GETPMSG = 181,
    SYSCALL_PUTPMSG = 182,
    SYSCALL_AFS_SYSCALL = 183,
    SYSCALL_TUXCALL = 184,
    SYSCALL_SECURITY = 185,
    SYSCALL_GETTID = 186,
    SYSCALL_READAHEAD = 187,
    SYSCALL_SETXATTR = 188,
    SYSCALL_LSETXATTR = 189,
    SYSCALL_FSETXATTR = 190,
    SYSCALL_GETXATTR = 191,
    SYSCALL_LGETXATTR = 192,
    SYSCALL_FGETXATTR = 193,
    SYSCALL_LISTXATTR = 194,
    SYSCALL_LLISTXATTR = 195,
    SYSCALL_FLISTXATTR = 196,
    SYSCALL_REMOVEXATTR = 197,
    SYSCALL_LREMOVEXATTR = 198,
    SYSCALL_FREMOVEXATTR = 199,
    SYSCALL_TKILL = 200,
    SYSCALL_TIME = 201,
    SYSCALL_FUTEX = 202,
    SYSCALL_SCHED_SETAFFINITY = 203,
    SYSCALL_SCHED_GETAFFINITY = 204,
    SYSCALL_SET_THREAD_AREA = 205,
    SYSCALL_IO_SETUP = 206,
    SYSCALL_IO_DESTROY = 207,
    SYSCALL_IO_GETEVENTS = 208,
    SYSCALL_IO_SUBMIT = 209,
    SYSCALL_IO_CANCEL = 210,
    SYSCALL_GET_THREAD_AREA = 211,
    SYSCALL_LOOKUP_DCOOKIE = 212,
    SYSCALL_EPOLL_CREATE = 213,
    SYSCALL_EPOLL_CTL_OLD = 214,
    SYSCALL_EPOLL_WAIT_OLD = 215,
    SYSCALL_REMAP_FILE_PAGES = 216,
    SYSCALL_GETDENTS64 = 217,
    SYSCALL_SET_TID_ADDRESS = 218,
    SYSCALL_RESTART_SYSCALL = 219,
    SYSCALL_SEMTIMEDOP = 220,
    SYSCALL_FADVISE64 = 221,
    SYSCALL_TIMER_CREATE = 222,
    SYSCALL_TIMER_SETTIME = 223,
    SYSCALL_TIMER_GETTIME = 224,
    SYSCALL_TIMER_GETOVERRUN = 225,
    SYSCALL_TIMER_DELETE = 226,
    SYSCALL_CLOCK_SETTIME = 227,
    SYSCALL_CLOCK_GETTIME = 228,
    SYSCALL_CLOCK_GETRES = 229,
    SYSCALL_CLOCK_NANOSLEEP = 230,
    SYSCALL_EXIT_GROUP = 231,
    SYSCALL_EPOLL_WAIT = 232,
    SYSCALL_EPOLL_CTL = 233,
    SYSCALL_TGKILL = 234,
    SYSCALL_UTIMES = 235,
    SYSCALL_VSERVER = 236,
    SYSCALL_MBIND = 237,
    SYSCALL_SET_MEMPOLICY = 238,
    SYSCALL_GET_MEMPOLICY = 239,
    SYSCALL_MQ_OPEN = 240,
    SYSCALL_MQ_UNLINK = 241,
    SYSCALL_MQ_TIMEDSEND = 242,
    SYSCALL_MQ_TIMEDRECEIVE = 243,
    SYSCALL_MQ_NOTIFY = 244,
    SYSCALL_MQ_GETSETATTR = 245,
    SYSCALL_KEXEC_LOAD = 246,
    SYSCALL_WAITID = 247,
    SYSCALL_ADD_KEY = 248,
    SYSCALL_REQUEST_KEY = 249,
    SYSCALL_KEYCTL = 250,
    SYSCALL_IOPRIO_SET = 251,
    SYSCALL_IOPRIO_GET = 252,
    SYSCALL_INOTIFY_INIT = 253,
    SYSCALL_INOTIFY_ADD_WATCH = 254,
    SYSCALL_INOTIFY_RM_WATCH = 255,
    SYSCALL_MIGRATE_PAGES = 256,
    SYSCALL_OPENAT = 257,
    SYSCALL_MKDIRAT = 258,
    SYSCALL_MKNODAT = 259,
    SYSCALL_FCHOWNAT = 260,
    SYSCALL_FUTIMESAT = 261,
    SYSCALL_NEWFSTATAT = 262,
    SYSCALL_UNLINKAT = 263,
    SYSCALL_RENAMEAT = 264,
    SYSCALL_LINKAT = 265,
    SYSCALL_SYMLINKAT = 266,
    SYSCALL_READLINKAT = 267,
    SYSCALL_FCHMODAT = 268,
    SYSCALL_FACCESSAT = 269,
    SYSCALL_PSELECT6 = 270,
    SYSCALL_PPOLL = 271,
    SYSCALL_UNSHARE = 272,
    SYSCALL_SET_ROBUST_LIST = 273,
    SYSCALL_GET_ROBUST_LIST = 274,
    SYSCALL_SPLICE = 275,
    SYSCALL_TEE = 276,
    SYSCALL_SYNC_FILE_RANGE = 277,
    SYSCALL_VMSPLICE = 278,
    SYSCALL_MOVE_PAGES = 279,
    SYSCALL_UTIMENSAT = 280,
    SYSCALL_EPOLL_PWAIT = 281,
    SYSCALL_SIGNALFD = 282,
    SYSCALL_TIMERFD_CREATE = 283,
    SYSCALL_EVENTFD = 284,
    SYSCALL_FALLOCATE = 285,
    SYSCALL_TIMERFD_SETTIME = 286,
    SYSCALL_TIMERFD_GETTIME = 287,
    SYSCALL_ACCEPT4 = 288,
    SYSCALL_SIGNALFD4 = 289,
    SYSCALL_EVENTFD2 = 290,
    SYSCALL_EPOLL_CREATE1 = 291,
    SYSCALL_DUP3 = 292,
    SYSCALL_PIPE2 = 293,
    SYSCALL_INOTIFY_INIT1 = 294,
    SYSCALL_PREADV = 295,
    SYSCALL_PWRITEV = 296,
    SYSCALL_RT_TGSIGQUEUEINFO = 297,
    SYSCALL_PERF_EVENT_OPEN = 298,
    SYSCALL_RECVMMSG = 299,
    SYSCALL_FANOTIFY_INIT = 300,
    SYSCALL_FANOTIFY_MARK = 301,
    SYSCALL_PRLIMIT64 = 302,
    SYSCALL_NAME_TO_HANDLE_AT = 303,
    SYSCALL_OPEN_BY_HANDLE_AT = 304,
    SYSCALL_CLOCK_ADJTIME = 305,
    SYSCALL_SYNCFS = 306,
    SYSCALL_SENDMMSG = 307,
    SYSCALL_SETNS = 308,
    SYSCALL_GETCPU = 309,
    SYSCALL_PROCESS_VM_READV = 310,
    SYSCALL_PROCESS_VM_WRITEV = 311,
    SYSCALL_KCMP = 312,
    SYSCALL_FINIT_MODULE = 313,
    SYSCALL_SCHED_SETATTR = 314,
    SYSCALL_SCHED_GETATTR = 315,
    SYSCALL_RENAMEAT2 = 316,
    SYSCALL_SECCOMP = 317,
    SYSCALL_GETRANDOM = 318,
    SYSCALL_MEMFD_CREATE = 319,
    SYSCALL_KEXEC_FILE_LOAD = 320,
    SYSCALL_BPF = 321,
    SYSCALL_EXECVEAT = 322,
    SYSCALL_USERFAULTFD = 323,
    SYSCALL_MEMBARRIER = 324,
    SYSCALL_MLOCK2 = 325,
    SYSCALL_COPY_FILE_RANGE = 326,
    SYSCALL_PREADV2 = 327,
    SYSCALL_PWRITEV2 = 328,
    SYSCALL_PKEY_MPROTECT = 329,
    SYSCALL_PKEY_ALLOC = 330,
    SYSCALL_PKEY_FREE = 331,
    SYSCALL_STATX = 332,
    SYSCALL_IO_PGETEVENTS = 333,
    SYSCALL_RSEQ = 334,
    SYSCALL_PIDFD_SEND_SIGNAL = 424,
    SYSCALL_IO_URING_SETUP = 425,
    SYSCALL_IO_URING_ENTER = 426,
    SYSCALL_IO_URING_REGISTER = 427,
    SYSCALL_OPEN_TREE = 428,
    SYSCALL_MOVE_MOUNT = 429,
    SYSCALL_FSOPEN = 430,
    SYSCALL_FSCONFIG = 431,
    SYSCALL_FSMOUNT = 432,
    SYSCALL_FSPICK = 433,
    SYSCALL_PIDFD_OPEN = 434,
    SYSCALL_CLONE3 = 435,
    SYSCALL_CLOSE_RANGE = 436,
    SYSCALL_OPENAT2 = 437,
    SYSCALL_PIDFD_GETFD = 438,
    SYSCALL_FACCESSAT2 = 439,
    SYSCALL_PROCESS_MADVISE = 440,
    SYSCALL_EPOLL_PWAIT2 = 441,
    SYSCALL_MOUNT_SETATTR = 442,
    SYSCALL_QUOTACTL_FD = 443,
    SYSCALL_LANDLOCK_CREATE_RULESET = 444,
    SYSCALL_LANDLOCK_ADD_RULE = 445,
    SYSCALL_LANDLOCK_RESTRICT_SELF = 446,
    SYSCALL_MEMFD_SECRET = 447,
    SYSCALL_PROCESS_MRELEASE = 448,
    SYSCALL_FUTEX_WAITV = 449,
    SYSCALL_SET_MEMPOLICY_HOME_NODE = 450,
    SYSCALL_CACHESTAT = 451,
    SYSCALL_FCHMODAT2 = 452,
    SYSCALL_MAP_SHADOW_STACK = 453,
    SYSCALL_FUTEX_WAKE = 454,
    SYSCALL_FUTEX_WAIT = 455,
    SYSCALL_FUTEX_REQUEUE = 456,
    SYSCALL_STATMOUNT = 457,
    SYSCALL_LISTMOUNT = 458,
    SYSCALL_LSM_GET_SELF_ATTR = 459,
    SYSCALL_LSM_SET_SELF_ATTR = 460,
    SYSCALL_LSM_LIST_MODULES = 461,
    SYSCALL_MSEAL = 462,
    SYSCALL_SETXATTRAT = 463,
    SYSCALL_GETXATTRAT = 464,
    SYSCALL_LISTXATTRAT = 465,
    SYSCALL_REMOVEXATTRAT = 466,
    SYSCALL_OPEN_TREE_ATTR = 467,
    SYSCALL_FILE_GETATTR = 468,
    SYSCALL_FILE_SETATTR = 469,
} SYSCALL_x86;

static __always_inline char*
syscall_x86_to_string(SYSCALL_x86 syscall) {
    switch(syscall) {
        case SYSCALL_READ:
            return "SYSCALL_READ";
        case SYSCALL_WRITE:
            return "SYSCALL_WRITE";
        case SYSCALL_OPEN:
            return "SYSCALL_OPEN";
        case SYSCALL_CLOSE:
            return "SYSCALL_CLOSE";
        case SYSCALL_STAT:
            return "SYSCALL_STAT";
        case SYSCALL_FSTAT:
            return "SYSCALL_FSTAT";
        case SYSCALL_LSTAT:
            return "SYSCALL_LSTAT";
        case SYSCALL_POLL:
            return "SYSCALL_POLL";
        case SYSCALL_LSEEK:
            return "SYSCALL_LSEEK";
        case SYSCALL_MMAP:
            return "SYSCALL_MMAP";
        case SYSCALL_MPROTECT:
            return "SYSCALL_MPROTECT";
        case SYSCALL_MUNMAP:
            return "SYSCALL_MUNMAP";
        case SYSCALL_BRK:
            return "SYSCALL_BRK";
        case SYSCALL_RT_SIGACTION:
            return "SYSCALL_RT_SIGACTION";
        case SYSCALL_RT_SIGPROCMASK:
            return "SYSCALL_RT_SIGPROCMASK";
        case SYSCALL_RT_SIGRETURN:
            return "SYSCALL_RT_SIGRETURN";
        case SYSCALL_IOCTL:
            return "SYSCALL_IOCTL";
        case SYSCALL_PREAD:
            return "SYSCALL_PREAD";
        case SYSCALL_PWRITE:
            return "SYSCALL_PWRITE";
        case SYSCALL_READV:
            return "SYSCALL_READV";
        case SYSCALL_WRITEV:
            return "SYSCALL_WRITEV";
        case SYSCALL_ACCESS:
            return "SYSCALL_ACCESS";
        case SYSCALL_PIPE:
            return "SYSCALL_PIPE";
        case SYSCALL_SELECT:
            return "SYSCALL_SELECT";
        case SYSCALL_SCHED_YIELD:
            return "SYSCALL_SCHED_YIELD";
        case SYSCALL_MREMAP:
            return "SYSCALL_MREMAP";
        case SYSCALL_MSYNC:
            return "SYSCALL_MSYNC";
        case SYSCALL_MINCORE:
            return "SYSCALL_MINCORE";
        case SYSCALL_MADVISE:
            return "SYSCALL_MADVISE";
        case SYSCALL_SHMGET:
            return "SYSCALL_SHMGET";
        case SYSCALL_SHMAT:
            return "SYSCALL_SHMAT";
        case SYSCALL_SHMCTL:
            return "SYSCALL_SHMCTL";
        case SYSCALL_DUP:
            return "SYSCALL_DUP";
        case SYSCALL_DUP2:
            return "SYSCALL_DUP2";
        case SYSCALL_PAUSE:
            return "SYSCALL_PAUSE";
        case SYSCALL_NANOSLEEP:
            return "SYSCALL_NANOSLEEP";
        case SYSCALL_GETITIMER:
            return "SYSCALL_GETITIMER";
        case SYSCALL_ALARM:
            return "SYSCALL_ALARM";
        case SYSCALL_SETITIMER:
            return "SYSCALL_SETITIMER";
        case SYSCALL_GETPID:
            return "SYSCALL_GETPID";
        case SYSCALL_SENDFILE:
            return "SYSCALL_SENDFILE";
        case SYSCALL_SOCKET:
            return "SYSCALL_SOCKET";
        case SYSCALL_CONNECT:
            return "SYSCALL_CONNECT";
        case SYSCALL_ACCEPT:
            return "SYSCALL_ACCEPT";
        case SYSCALL_SENDTO:
            return "SYSCALL_SENDTO";
        case SYSCALL_RECVFROM:
            return "SYSCALL_RECVFROM";
        case SYSCALL_SENDMSG:
            return "SYSCALL_SENDMSG";
        case SYSCALL_RECVMSG:
            return "SYSCALL_RECVMSG";
        case SYSCALL_SHUTDOWN:
            return "SYSCALL_SHUTDOWN";
        case SYSCALL_BIND:
            return "SYSCALL_BIND";
        case SYSCALL_LISTEN:
            return "SYSCALL_LISTEN";
        case SYSCALL_GETSOCKNAME:
            return "SYSCALL_GETSOCKNAME";
        case SYSCALL_GETPEERNAME:
            return "SYSCALL_GETPEERNAME";
        case SYSCALL_SOCKETPAIR:
            return "SYSCALL_SOCKETPAIR";
        case SYSCALL_SETSOCKOPT:
            return "SYSCALL_SETSOCKOPT";
        case SYSCALL_GETSOCKOPT:
            return "SYSCALL_GETSOCKOPT";
        case SYSCALL_CLONE:
            return "SYSCALL_CLONE";
        case SYSCALL_FORK:
            return "SYSCALL_FORK";
        case SYSCALL_VFORK:
            return "SYSCALL_VFORK";
        case SYSCALL_EXECVE:
            return "SYSCALL_EXECVE";
        case SYSCALL_EXIT:
            return "SYSCALL_EXIT";
        case SYSCALL_WAIT4:
            return "SYSCALL_WAIT4";
        case SYSCALL_KILL:
            return "SYSCALL_KILL";
        case SYSCALL_UNAME:
            return "SYSCALL_UNAME";
        case SYSCALL_SEMGET:
            return "SYSCALL_SEMGET";
        case SYSCALL_SEMOP:
            return "SYSCALL_SEMOP";
        case SYSCALL_SEMCTL:
            return "SYSCALL_SEMCTL";
        case SYSCALL_SHMDT:
            return "SYSCALL_SHMDT";
        case SYSCALL_MSGGET:
            return "SYSCALL_MSGGET";
        case SYSCALL_MSGSND:
            return "SYSCALL_MSGSND";
        case SYSCALL_MSGRCV:
            return "SYSCALL_MSGRCV";
        case SYSCALL_MSGCTL:
            return "SYSCALL_MSGCTL";
        case SYSCALL_FCNTL:
            return "SYSCALL_FCNTL";
        case SYSCALL_FLOCK:
            return "SYSCALL_FLOCK";
        case SYSCALL_FSYNC:
            return "SYSCALL_FSYNC";
        case SYSCALL_FDATASYNC:
            return "SYSCALL_FDATASYNC";
        case SYSCALL_TRUNCATE:
            return "SYSCALL_TRUNCATE";
        case SYSCALL_FTRUNCATE:
            return "SYSCALL_FTRUNCATE";
        case SYSCALL_GETDENTS:
            return "SYSCALL_GETDENTS";
        case SYSCALL_GETCWD:
            return "SYSCALL_GETCWD";
        case SYSCALL_CHDIR:
            return "SYSCALL_CHDIR";
        case SYSCALL_FCHDIR:
            return "SYSCALL_FCHDIR";
        case SYSCALL_RENAME:
            return "SYSCALL_RENAME";
        case SYSCALL_MKDIR:
            return "SYSCALL_MKDIR";
        case SYSCALL_RMDIR:
            return "SYSCALL_RMDIR";
        case SYSCALL_CREAT:
            return "SYSCALL_CREAT";
        case SYSCALL_LINK:
            return "SYSCALL_LINK";
        case SYSCALL_UNLINK:
            return "SYSCALL_UNLINK";
        case SYSCALL_SYMLINK:
            return "SYSCALL_SYMLINK";
        case SYSCALL_READLINK:
            return "SYSCALL_READLINK";
        case SYSCALL_CHMOD:
            return "SYSCALL_CHMOD";
        case SYSCALL_FCHMOD:
            return "SYSCALL_FCHMOD";
        case SYSCALL_CHOWN:
            return "SYSCALL_CHOWN";
        case SYSCALL_FCHOWN:
            return "SYSCALL_FCHOWN";
        case SYSCALL_LCHOWN:
            return "SYSCALL_LCHOWN";
        case SYSCALL_UMASK:
            return "SYSCALL_UMASK";
        case SYSCALL_GETTIMEOFDAY:
            return "SYSCALL_GETTIMEOFDAY";
        case SYSCALL_GETRLIMIT:
            return "SYSCALL_GETRLIMIT";
        case SYSCALL_GETRUSAGE:
            return "SYSCALL_GETRUSAGE";
        case SYSCALL_SYSINFO:
            return "SYSCALL_SYSINFO";
        case SYSCALL_TIMES:
            return "SYSCALL_TIMES";
        case SYSCALL_PTRACE:
            return "SYSCALL_PTRACE";
        case SYSCALL_GETUID:
            return "SYSCALL_GETUID";
        case SYSCALL_SYSLOG:
            return "SYSCALL_SYSLOG";
        case SYSCALL_GETGID:
            return "SYSCALL_GETGID";
        case SYSCALL_SETUID:
            return "SYSCALL_SETUID";
        case SYSCALL_SETGID:
            return "SYSCALL_SETGID";
        case SYSCALL_GETEUID:
            return "SYSCALL_GETEUID";
        case SYSCALL_GETEGID:
            return "SYSCALL_GETEGID";
        case SYSCALL_SETPGID:
            return "SYSCALL_SETPGID";
        case SYSCALL_GETPPID:
            return "SYSCALL_GETPPID";
        case SYSCALL_GETPGRP:
            return "SYSCALL_GETPGRP";
        case SYSCALL_SETSID:
            return "SYSCALL_SETSID";
        case SYSCALL_SETREUID:
            return "SYSCALL_SETREUID";
        case SYSCALL_SETREGID:
            return "SYSCALL_SETREGID";
        case SYSCALL_GETGROUPS:
            return "SYSCALL_GETGROUPS";
        case SYSCALL_SETGROUPS:
            return "SYSCALL_SETGROUPS";
        case SYSCALL_SETRESUID:
            return "SYSCALL_SETRESUID";
        case SYSCALL_GETRESUID:
            return "SYSCALL_GETRESUID";
        case SYSCALL_SETRESGID:
            return "SYSCALL_SETRESGID";
        case SYSCALL_GETRESGID:
            return "SYSCALL_GETRESGID";
        case SYSCALL_GETPGID:
            return "SYSCALL_GETPGID";
        case SYSCALL_SETFSUID:
            return "SYSCALL_SETFSUID";
        case SYSCALL_SETFSGID:
            return "SYSCALL_SETFSGID";
        case SYSCALL_GETSID:
            return "SYSCALL_GETSID";
        case SYSCALL_CAPGET:
            return "SYSCALL_CAPGET";
        case SYSCALL_CAPSET:
            return "SYSCALL_CAPSET";
        case SYSCALL_RT_SIGPENDING:
            return "SYSCALL_RT_SIGPENDING";
        case SYSCALL_RT_SIGTIMEDWAIT:
            return "SYSCALL_RT_SIGTIMEDWAIT";
        case SYSCALL_RT_SIGQUEUEINFO:
            return "SYSCALL_RT_SIGQUEUEINFO";
        case SYSCALL_RT_SIGSUSPEND:
            return "SYSCALL_RT_SIGSUSPEND";
        case SYSCALL_SIGALTSTACK:
            return "SYSCALL_SIGALTSTACK";
        case SYSCALL_UTIME:
            return "SYSCALL_UTIME";
        case SYSCALL_MKNOD:
            return "SYSCALL_MKNOD";
        case SYSCALL_USELIB:
            return "SYSCALL_USELIB";
        case SYSCALL_PERSONALITY:
            return "SYSCALL_PERSONALITY";
        case SYSCALL_USTAT:
            return "SYSCALL_USTAT";
        case SYSCALL_STATFS:
            return "SYSCALL_STATFS";
        case SYSCALL_FSTATFS:
            return "SYSCALL_FSTATFS";
        case SYSCALL_SYSFS:
            return "SYSCALL_SYSFS";
        case SYSCALL_GETPRIORITY:
            return "SYSCALL_GETPRIORITY";
        case SYSCALL_SETPRIORITY:
            return "SYSCALL_SETPRIORITY";
        case SYSCALL_SCHED_SETPARAM:
            return "SYSCALL_SCHED_SETPARAM";
        case SYSCALL_SCHED_GETPARAM:
            return "SYSCALL_SCHED_GETPARAM";
        case SYSCALL_SCHED_SETSCHEDULER:
            return "SYSCALL_SCHED_SETSCHEDULER";
        case SYSCALL_SCHED_GETSCHEDULER:
            return "SYSCALL_SCHED_GETSCHEDULER";
        case SYSCALL_SCHED_GET_PRIORITY_MAX:
            return "SYSCALL_SCHED_GET_PRIORITY_MAX";
        case SYSCALL_SCHED_GET_PRIORITY_MIN:
            return "SYSCALL_SCHED_GET_PRIORITY_MIN";
        case SYSCALL_SCHED_RR_GET_INTERVAL:
            return "SYSCALL_SCHED_RR_GET_INTERVAL";
        case SYSCALL_MLOCK:
            return "SYSCALL_MLOCK";
        case SYSCALL_MUNLOCK:
            return "SYSCALL_MUNLOCK";
        case SYSCALL_MLOCKALL:
            return "SYSCALL_MLOCKALL";
        case SYSCALL_MUNLOCKALL:
            return "SYSCALL_MUNLOCKALL";
        case SYSCALL_VHANGUP:
            return "SYSCALL_VHANGUP";
        case SYSCALL_MODIFY_LDT:
            return "SYSCALL_MODIFY_LDT";
        case SYSCALL_PIVOT_ROOT:
            return "SYSCALL_PIVOT_ROOT";
        case SYSCALL__SYSCTL:
            return "SYSCALL__SYSCTL";
        case SYSCALL_PRCTL:
            return "SYSCALL_PRCTL";
        case SYSCALL_ARCH_PRCTL:
            return "SYSCALL_ARCH_PRCTL";
        case SYSCALL_ADJTIMEX:
            return "SYSCALL_ADJTIMEX";
        case SYSCALL_SETRLIMIT:
            return "SYSCALL_SETRLIMIT";
        case SYSCALL_CHROOT:
            return "SYSCALL_CHROOT";
        case SYSCALL_SYNC:
            return "SYSCALL_SYNC";
        case SYSCALL_ACCT:
            return "SYSCALL_ACCT";
        case SYSCALL_SETTIMEOFDAY:
            return "SYSCALL_SETTIMEOFDAY";
        case SYSCALL_MOUNT:
            return "SYSCALL_MOUNT";
        case SYSCALL_UMOUNT2:
            return "SYSCALL_UMOUNT2";
        case SYSCALL_SWAPON:
            return "SYSCALL_SWAPON";
        case SYSCALL_SWAPOFF:
            return "SYSCALL_SWAPOFF";
        case SYSCALL_REBOOT:
            return "SYSCALL_REBOOT";
        case SYSCALL_SETHOSTNAME:
            return "SYSCALL_SETHOSTNAME";
        case SYSCALL_SETDOMAINNAME:
            return "SYSCALL_SETDOMAINNAME";
        case SYSCALL_IOPL:
            return "SYSCALL_IOPL";
        case SYSCALL_IOPERM:
            return "SYSCALL_IOPERM";
        case SYSCALL_CREATE_MODULE:
            return "SYSCALL_CREATE_MODULE";
        case SYSCALL_INIT_MODULE:
            return "SYSCALL_INIT_MODULE";
        case SYSCALL_DELETE_MODULE:
            return "SYSCALL_DELETE_MODULE";
        case SYSCALL_GET_KERNEL_SYMS:
            return "SYSCALL_GET_KERNEL_SYMS";
        case SYSCALL_QUERY_MODULE:
            return "SYSCALL_QUERY_MODULE";
        case SYSCALL_QUOTACTL:
            return "SYSCALL_QUOTACTL";
        case SYSCALL_NFSSERVCTL:
            return "SYSCALL_NFSSERVCTL";
        case SYSCALL_GETPMSG:
            return "SYSCALL_GETPMSG";
        case SYSCALL_PUTPMSG:
            return "SYSCALL_PUTPMSG";
        case SYSCALL_AFS_SYSCALL:
            return "SYSCALL_AFS_SYSCALL";
        case SYSCALL_TUXCALL:
            return "SYSCALL_TUXCALL";
        case SYSCALL_SECURITY:
            return "SYSCALL_SECURITY";
        case SYSCALL_GETTID:
            return "SYSCALL_GETTID";
        case SYSCALL_READAHEAD:
            return "SYSCALL_READAHEAD";
        case SYSCALL_SETXATTR:
            return "SYSCALL_SETXATTR";
        case SYSCALL_LSETXATTR:
            return "SYSCALL_LSETXATTR";
        case SYSCALL_FSETXATTR:
            return "SYSCALL_FSETXATTR";
        case SYSCALL_GETXATTR:
            return "SYSCALL_GETXATTR";
        case SYSCALL_LGETXATTR:
            return "SYSCALL_LGETXATTR";
        case SYSCALL_FGETXATTR:
            return "SYSCALL_FGETXATTR";
        case SYSCALL_LISTXATTR:
            return "SYSCALL_LISTXATTR";
        case SYSCALL_LLISTXATTR:
            return "SYSCALL_LLISTXATTR";
        case SYSCALL_FLISTXATTR:
            return "SYSCALL_FLISTXATTR";
        case SYSCALL_REMOVEXATTR:
            return "SYSCALL_REMOVEXATTR";
        case SYSCALL_LREMOVEXATTR:
            return "SYSCALL_LREMOVEXATTR";
        case SYSCALL_FREMOVEXATTR:
            return "SYSCALL_FREMOVEXATTR";
        case SYSCALL_TKILL:
            return "SYSCALL_TKILL";
        case SYSCALL_TIME:
            return "SYSCALL_TIME";
        case SYSCALL_FUTEX:
            return "SYSCALL_FUTEX";
        case SYSCALL_SCHED_SETAFFINITY:
            return "SYSCALL_SCHED_SETAFFINITY";
        case SYSCALL_SCHED_GETAFFINITY:
            return "SYSCALL_SCHED_GETAFFINITY";
        case SYSCALL_SET_THREAD_AREA:
            return "SYSCALL_SET_THREAD_AREA";
        case SYSCALL_IO_SETUP:
            return "SYSCALL_IO_SETUP";
        case SYSCALL_IO_DESTROY:
            return "SYSCALL_IO_DESTROY";
        case SYSCALL_IO_GETEVENTS:
            return "SYSCALL_IO_GETEVENTS";
        case SYSCALL_IO_SUBMIT:
            return "SYSCALL_IO_SUBMIT";
        case SYSCALL_IO_CANCEL:
            return "SYSCALL_IO_CANCEL";
        case SYSCALL_GET_THREAD_AREA:
            return "SYSCALL_GET_THREAD_AREA";
        case SYSCALL_LOOKUP_DCOOKIE:
            return "SYSCALL_LOOKUP_DCOOKIE";
        case SYSCALL_EPOLL_CREATE:
            return "SYSCALL_EPOLL_CREATE";
        case SYSCALL_EPOLL_CTL_OLD:
            return "SYSCALL_EPOLL_CTL_OLD";
        case SYSCALL_EPOLL_WAIT_OLD:
            return "SYSCALL_EPOLL_WAIT_OLD";
        case SYSCALL_REMAP_FILE_PAGES:
            return "SYSCALL_REMAP_FILE_PAGES";
        case SYSCALL_GETDENTS64:
            return "SYSCALL_GETDENTS64";
        case SYSCALL_SET_TID_ADDRESS:
            return "SYSCALL_SET_TID_ADDRESS";
        case SYSCALL_RESTART_SYSCALL:
            return "SYSCALL_RESTART_SYSCALL";
        case SYSCALL_SEMTIMEDOP:
            return "SYSCALL_SEMTIMEDOP";
        case SYSCALL_FADVISE64:
            return "SYSCALL_FADVISE64";
        case SYSCALL_TIMER_CREATE:
            return "SYSCALL_TIMER_CREATE";
        case SYSCALL_TIMER_SETTIME:
            return "SYSCALL_TIMER_SETTIME";
        case SYSCALL_TIMER_GETTIME:
            return "SYSCALL_TIMER_GETTIME";
        case SYSCALL_TIMER_GETOVERRUN:
            return "SYSCALL_TIMER_GETOVERRUN";
        case SYSCALL_TIMER_DELETE:
            return "SYSCALL_TIMER_DELETE";
        case SYSCALL_CLOCK_SETTIME:
            return "SYSCALL_CLOCK_SETTIME";
        case SYSCALL_CLOCK_GETTIME:
            return "SYSCALL_CLOCK_GETTIME";
        case SYSCALL_CLOCK_GETRES:
            return "SYSCALL_CLOCK_GETRES";
        case SYSCALL_CLOCK_NANOSLEEP:
            return "SYSCALL_CLOCK_NANOSLEEP";
        case SYSCALL_EXIT_GROUP:
            return "SYSCALL_EXIT_GROUP";
        case SYSCALL_EPOLL_WAIT:
            return "SYSCALL_EPOLL_WAIT";
        case SYSCALL_EPOLL_CTL:
            return "SYSCALL_EPOLL_CTL";
        case SYSCALL_TGKILL:
            return "SYSCALL_TGKILL";
        case SYSCALL_UTIMES:
            return "SYSCALL_UTIMES";
        case SYSCALL_VSERVER:
            return "SYSCALL_VSERVER";
        case SYSCALL_MBIND:
            return "SYSCALL_MBIND";
        case SYSCALL_SET_MEMPOLICY:
            return "SYSCALL_SET_MEMPOLICY";
        case SYSCALL_GET_MEMPOLICY:
            return "SYSCALL_GET_MEMPOLICY";
        case SYSCALL_MQ_OPEN:
            return "SYSCALL_MQ_OPEN";
        case SYSCALL_MQ_UNLINK:
            return "SYSCALL_MQ_UNLINK";
        case SYSCALL_MQ_TIMEDSEND:
            return "SYSCALL_MQ_TIMEDSEND";
        case SYSCALL_MQ_TIMEDRECEIVE:
            return "SYSCALL_MQ_TIMEDRECEIVE";
        case SYSCALL_MQ_NOTIFY:
            return "SYSCALL_MQ_NOTIFY";
        case SYSCALL_MQ_GETSETATTR:
            return "SYSCALL_MQ_GETSETATTR";
        case SYSCALL_KEXEC_LOAD:
            return "SYSCALL_KEXEC_LOAD";
        case SYSCALL_WAITID:
            return "SYSCALL_WAITID";
        case SYSCALL_ADD_KEY:
            return "SYSCALL_ADD_KEY";
        case SYSCALL_REQUEST_KEY:
            return "SYSCALL_REQUEST_KEY";
        case SYSCALL_KEYCTL:
            return "SYSCALL_KEYCTL";
        case SYSCALL_IOPRIO_SET:
            return "SYSCALL_IOPRIO_SET";
        case SYSCALL_IOPRIO_GET:
            return "SYSCALL_IOPRIO_GET";
        case SYSCALL_INOTIFY_INIT:
            return "SYSCALL_INOTIFY_INIT";
        case SYSCALL_INOTIFY_ADD_WATCH:
            return "SYSCALL_INOTIFY_ADD_WATCH";
        case SYSCALL_INOTIFY_RM_WATCH:
            return "SYSCALL_INOTIFY_RM_WATCH";
        case SYSCALL_MIGRATE_PAGES:
            return "SYSCALL_MIGRATE_PAGES";
        case SYSCALL_OPENAT:
            return "SYSCALL_OPENAT";
        case SYSCALL_MKDIRAT:
            return "SYSCALL_MKDIRAT";
        case SYSCALL_MKNODAT:
            return "SYSCALL_MKNODAT";
        case SYSCALL_FCHOWNAT:
            return "SYSCALL_FCHOWNAT";
        case SYSCALL_FUTIMESAT:
            return "SYSCALL_FUTIMESAT";
        case SYSCALL_NEWFSTATAT:
            return "SYSCALL_NEWFSTATAT";
        case SYSCALL_UNLINKAT:
            return "SYSCALL_UNLINKAT";
        case SYSCALL_RENAMEAT:
            return "SYSCALL_RENAMEAT";
        case SYSCALL_LINKAT:
            return "SYSCALL_LINKAT";
        case SYSCALL_SYMLINKAT:
            return "SYSCALL_SYMLINKAT";
        case SYSCALL_READLINKAT:
            return "SYSCALL_READLINKAT";
        case SYSCALL_FCHMODAT:
            return "SYSCALL_FCHMODAT";
        case SYSCALL_FACCESSAT:
            return "SYSCALL_FACCESSAT";
        case SYSCALL_PSELECT6:
            return "SYSCALL_PSELECT6";
        case SYSCALL_PPOLL:
            return "SYSCALL_PPOLL";
        case SYSCALL_UNSHARE:
            return "SYSCALL_UNSHARE";
        case SYSCALL_SET_ROBUST_LIST:
            return "SYSCALL_SET_ROBUST_LIST";
        case SYSCALL_GET_ROBUST_LIST:
            return "SYSCALL_GET_ROBUST_LIST";
        case SYSCALL_SPLICE:
            return "SYSCALL_SPLICE";
        case SYSCALL_TEE:
            return "SYSCALL_TEE";
        case SYSCALL_SYNC_FILE_RANGE:
            return "SYSCALL_SYNC_FILE_RANGE";
        case SYSCALL_VMSPLICE:
            return "SYSCALL_VMSPLICE";
        case SYSCALL_MOVE_PAGES:
            return "SYSCALL_MOVE_PAGES";
        case SYSCALL_UTIMENSAT:
            return "SYSCALL_UTIMENSAT";
        case SYSCALL_EPOLL_PWAIT:
            return "SYSCALL_EPOLL_PWAIT";
        case SYSCALL_SIGNALFD:
            return "SYSCALL_SIGNALFD";
        case SYSCALL_TIMERFD_CREATE:
            return "SYSCALL_TIMERFD_CREATE";
        case SYSCALL_EVENTFD:
            return "SYSCALL_EVENTFD";
        case SYSCALL_FALLOCATE:
            return "SYSCALL_FALLOCATE";
        case SYSCALL_TIMERFD_SETTIME:
            return "SYSCALL_TIMERFD_SETTIME";
        case SYSCALL_TIMERFD_GETTIME:
            return "SYSCALL_TIMERFD_GETTIME";
        case SYSCALL_ACCEPT4:
            return "SYSCALL_ACCEPT4";
        case SYSCALL_SIGNALFD4:
            return "SYSCALL_SIGNALFD4";
        case SYSCALL_EVENTFD2:
            return "SYSCALL_EVENTFD2";
        case SYSCALL_EPOLL_CREATE1:
            return "SYSCALL_EPOLL_CREATE1";
        case SYSCALL_DUP3:
            return "SYSCALL_DUP3";
        case SYSCALL_PIPE2:
            return "SYSCALL_PIPE2";
        case SYSCALL_INOTIFY_INIT1:
            return "SYSCALL_INOTIFY_INIT1";
        case SYSCALL_PREADV:
            return "SYSCALL_PREADV";
        case SYSCALL_PWRITEV:
            return "SYSCALL_PWRITEV";
        case SYSCALL_RT_TGSIGQUEUEINFO:
            return "SYSCALL_RT_TGSIGQUEUEINFO";
        case SYSCALL_PERF_EVENT_OPEN:
            return "SYSCALL_PERF_EVENT_OPEN";
        case SYSCALL_RECVMMSG:
            return "SYSCALL_RECVMMSG";
        case SYSCALL_FANOTIFY_INIT:
            return "SYSCALL_FANOTIFY_INIT";
        case SYSCALL_FANOTIFY_MARK:
            return "SYSCALL_FANOTIFY_MARK";
        case SYSCALL_PRLIMIT64:
            return "SYSCALL_PRLIMIT64";
        case SYSCALL_NAME_TO_HANDLE_AT:
            return "SYSCALL_NAME_TO_HANDLE_AT";
        case SYSCALL_OPEN_BY_HANDLE_AT:
            return "SYSCALL_OPEN_BY_HANDLE_AT";
        case SYSCALL_CLOCK_ADJTIME:
            return "SYSCALL_CLOCK_ADJTIME";
        case SYSCALL_SYNCFS:
            return "SYSCALL_SYNCFS";
        case SYSCALL_SENDMMSG:
            return "SYSCALL_SENDMMSG";
        case SYSCALL_SETNS:
            return "SYSCALL_SETNS";
        case SYSCALL_GETCPU:
            return "SYSCALL_GETCPU";
        case SYSCALL_PROCESS_VM_READV:
            return "SYSCALL_PROCESS_VM_READV";
        case SYSCALL_PROCESS_VM_WRITEV:
            return "SYSCALL_PROCESS_VM_WRITEV";
        case SYSCALL_KCMP:
            return "SYSCALL_KCMP";
        case SYSCALL_FINIT_MODULE:
            return "SYSCALL_FINIT_MODULE";
        case SYSCALL_SCHED_SETATTR:
            return "SYSCALL_SCHED_SETATTR";
        case SYSCALL_SCHED_GETATTR:
            return "SYSCALL_SCHED_GETATTR";
        case SYSCALL_RENAMEAT2:
            return "SYSCALL_RENAMEAT2";
        case SYSCALL_SECCOMP:
            return "SYSCALL_SECCOMP";
        case SYSCALL_GETRANDOM:
            return "SYSCALL_GETRANDOM";
        case SYSCALL_MEMFD_CREATE:
            return "SYSCALL_MEMFD_CREATE";
        case SYSCALL_KEXEC_FILE_LOAD:
            return "SYSCALL_KEXEC_FILE_LOAD";
        case SYSCALL_BPF:
            return "SYSCALL_BPF";
        case SYSCALL_EXECVEAT:
            return "SYSCALL_EXECVEAT";
        case SYSCALL_USERFAULTFD:
            return "SYSCALL_USERFAULTFD";
        case SYSCALL_MEMBARRIER:
            return "SYSCALL_MEMBARRIER";
        case SYSCALL_MLOCK2:
            return "SYSCALL_MLOCK2";
        case SYSCALL_COPY_FILE_RANGE:
            return "SYSCALL_COPY_FILE_RANGE";
        case SYSCALL_PREADV2:
            return "SYSCALL_PREADV2";
        case SYSCALL_PWRITEV2:
            return "SYSCALL_PWRITEV2";
        case SYSCALL_PKEY_MPROTECT:
            return "SYSCALL_PKEY_MPROTECT";
        case SYSCALL_PKEY_ALLOC:
            return "SYSCALL_PKEY_ALLOC";
        case SYSCALL_PKEY_FREE:
            return "SYSCALL_PKEY_FREE";
        case SYSCALL_STATX:
            return "SYSCALL_STATX";
        case SYSCALL_IO_PGETEVENTS:
            return "SYSCALL_IO_PGETEVENTS";
        case SYSCALL_RSEQ:
            return "SYSCALL_RSEQ";
        case SYSCALL_PIDFD_SEND_SIGNAL:
            return "SYSCALL_PIDFD_SEND_SIGNAL";
        case SYSCALL_IO_URING_SETUP:
            return "SYSCALL_IO_URING_SETUP";
        case SYSCALL_IO_URING_ENTER:
            return "SYSCALL_IO_URING_ENTER";
        case SYSCALL_IO_URING_REGISTER:
            return "SYSCALL_IO_URING_REGISTER";
        case SYSCALL_OPEN_TREE:
            return "SYSCALL_OPEN_TREE";
        case SYSCALL_MOVE_MOUNT:
            return "SYSCALL_MOVE_MOUNT";
        case SYSCALL_FSOPEN:
            return "SYSCALL_FSOPEN";
        case SYSCALL_FSCONFIG:
            return "SYSCALL_FSCONFIG";
        case SYSCALL_FSMOUNT:
            return "SYSCALL_FSMOUNT";
        case SYSCALL_FSPICK:
            return "SYSCALL_FSPICK";
        case SYSCALL_PIDFD_OPEN:
            return "SYSCALL_PIDFD_OPEN";
        case SYSCALL_CLONE3:
            return "SYSCALL_CLONE3";
        case SYSCALL_CLOSE_RANGE:
            return "SYSCALL_CLOSE_RANGE";
        case SYSCALL_OPENAT2:
            return "SYSCALL_OPENAT2";
        case SYSCALL_PIDFD_GETFD:
            return "SYSCALL_PIDFD_GETFD";
        case SYSCALL_FACCESSAT2:
            return "SYSCALL_FACCESSAT2";
        case SYSCALL_PROCESS_MADVISE:
            return "SYSCALL_PROCESS_MADVISE";
        case SYSCALL_EPOLL_PWAIT2:
            return "SYSCALL_EPOLL_PWAIT2";
        case SYSCALL_MOUNT_SETATTR:
            return "SYSCALL_MOUNT_SETATTR";
        case SYSCALL_QUOTACTL_FD:
            return "SYSCALL_QUOTACTL_FD";
        case SYSCALL_LANDLOCK_CREATE_RULESET:
            return "SYSCALL_LANDLOCK_CREATE_RULESET";
        case SYSCALL_LANDLOCK_ADD_RULE:
            return "SYSCALL_LANDLOCK_ADD_RULE";
        case SYSCALL_LANDLOCK_RESTRICT_SELF:
            return "SYSCALL_LANDLOCK_RESTRICT_SELF";
        case SYSCALL_MEMFD_SECRET:
            return "SYSCALL_MEMFD_SECRET";
        case SYSCALL_PROCESS_MRELEASE:
            return "SYSCALL_PROCESS_MRELEASE";
        case SYSCALL_FUTEX_WAITV:
            return "SYSCALL_FUTEX_WAITV";
        case SYSCALL_SET_MEMPOLICY_HOME_NODE:
            return "SYSCALL_SET_MEMPOLICY_HOME_NODE";
        case SYSCALL_CACHESTAT:
            return "SYSCALL_CACHESTAT";
        case SYSCALL_FCHMODAT2:
            return "SYSCALL_FCHMODAT2";
        case SYSCALL_MAP_SHADOW_STACK:
            return "SYSCALL_MAP_SHADOW_STACK";
        case SYSCALL_FUTEX_WAKE:
            return "SYSCALL_FUTEX_WAKE";
        case SYSCALL_FUTEX_WAIT:
            return "SYSCALL_FUTEX_WAIT";
        case SYSCALL_FUTEX_REQUEUE:
            return "SYSCALL_FUTEX_REQUEUE";
        case SYSCALL_STATMOUNT:
            return "SYSCALL_STATMOUNT";
        case SYSCALL_LISTMOUNT:
            return "SYSCALL_LISTMOUNT";
        case SYSCALL_LSM_GET_SELF_ATTR:
            return "SYSCALL_LSM_GET_SELF_ATTR";
        case SYSCALL_LSM_SET_SELF_ATTR:
            return "SYSCALL_LSM_SET_SELF_ATTR";
        case SYSCALL_LSM_LIST_MODULES:
            return "SYSCALL_LSM_LIST_MODULES";
        case SYSCALL_MSEAL:
            return "SYSCALL_MSEAL";
        case SYSCALL_SETXATTRAT:
            return "SYSCALL_SETXATTRAT";
        case SYSCALL_GETXATTRAT:
            return "SYSCALL_GETXATTRAT";
        case SYSCALL_LISTXATTRAT:
            return "SYSCALL_LISTXATTRAT";
        case SYSCALL_REMOVEXATTRAT:
            return "SYSCALL_REMOVEXATTRAT";
        case SYSCALL_OPEN_TREE_ATTR:
            return "SYSCALL_OPEN_TREE_ATTR";
        case SYSCALL_FILE_GETATTR:
            return "SYSCALL_FILE_GETATTR";
        case SYSCALL_FILE_SETATTR:
            return "SYSCALL_FILE_SETATTR";
    }
}
