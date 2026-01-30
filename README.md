# cerberusD

It is a dynamic analysis engine, that makes use of AI to improve the security
of linux systems.

Our system performs real-time kernel telemetry by capturing process-specific syscalls,
which serve as input for an AI-driven behavioral analysis engine.

This engine generates a dynamic trust score that dictates the level of enforcement
applied; as the score decreases, the system incrementally tightens sandboxing 
restrictions to mitigate potential threats.

## Run locally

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


To run the whole project you need to:

1. Start the trust engine with `source .venv/bin/activate && cd trust && python3 load_cluster.py`
2. Start the sandbox engine with `cd sandbox && make run && sudo ./main.o`
3. Set-up the monitor bpf hooks with `cd monitor && sudo make load`
4. Start the main daemon with cd daemon && make run && sudo ./main.o

Each of the above (except 3) need be in a separate shell.

# Software Design Document

You can find more about the specifications of the project [here](./SDD.md).
