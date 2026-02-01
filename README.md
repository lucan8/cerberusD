# cerberusD

It is a dynamic analysis engine, that makes use of AI to improve the security
of linux systems.

Our system performs real-time kernel telemetry by capturing process-specific syscalls,
which serve as input for an AI-driven behavioral analysis engine.

This engine generates a dynamic trust score that dictates the level of enforcement
applied; as the score decreases, the system incrementally tightens sandboxing 
restrictions to mitigate potential threats.

## Run locally

If you have an older kernel version and use grub make sure to have the
following `GRUB_CMDLINE_LINUX_DEFAULT`.

`GRUB_CMDLINE_LINUX_DEFAULT="quiet splash lsm=landlock,lockdown,yama,integrity,apparmor,bpf"`

It can be found at `/etc/default/grub` after that  run `sudo update-grub` and `reboot`.

Also run the following check to make sure you have everyting setup and ready to go.

- your kernel needs to have a `version >= 5.13` (check with `uname -r`)
- it must have been compiled using `CONFIG_BPF_LSM=y` (check with `grep CONFIG_BPF_LSM /boot/config-$(uname -r)`)
- it mush have been booted with the lsm parameter (check with `cat /sys/kernel/security/lsm`, it's output should contain `bpf`)

### Dependencies

- make
- git
- clang
- gcc
- bpf
- clang
- llvm
- libbpf
- linux-headers
- lib32-glibc
- uthash

On ArchLinux you can run
`pacman -S --noconfirm make git clang gcc bpf clang llvm libbpf linux-headers lib32-glibc uthash`

To run the whole project you need to execute the following commands from the root directory:

1. `make build`
2. `sudo make load-monitor`
3. `sudo make run-cluster` in a different shell
4. `sudo make run-sandbox` in a different shell
5. `sudo make run-daemon` in a different shell

# Software Design Document

You can find more about the specifications of the project [here](./SDD.md).

# Software Architecture

You can find more about the architecture specifications of the project [here](./architecture.md).

# [Project Demo](https://drive.google.com/file/d/1QfiXCZL7QNwQB1KfpFJ2gv4fut_1ku_U/view?usp=sharing)

# Security Analysis

You can find more about the security analysis of the project [here](./security_analysis.md).
