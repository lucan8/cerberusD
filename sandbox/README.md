# Set-up

## LSM hooks

Linux Security Modules are part of our sandboxing engine and they require the following things:

- your kernel needs to have a version >= 5.13 (check with "uname -r")
- it must have been compiled using CONFIG_BPF_LSM=y (check with "grep CONFIG_BPF_LSM /boot/config-$(uname -r)")
- it mush have been booted with the lsm parameter (check with "cat /sys/kernel/security/lsm", it's output should contain "bpf")

