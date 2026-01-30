# cerberusD

# Run locally

## Dependencies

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

1. Start the trust engine with source .venv/bin/activate && cd trust && python3 load_cluster.py
2. Start the sandbox engine with cd sandbox && make run && sudo ./main.o
3. Set-up the monitor bpf hooks with cd monitor && sudo make load
4. Start the main daemon with cd daemon && make run && sudo ./main.o

Each of the above (except 3) need be in a separate shell.


## Product Vision
FOR  anyone who wants to defend against malware,

WHO values the ability to run a binary securely, without breaches,

cerberusD is a secure task manager,

THAT virtualizes processes in a sandbox,

UNLIKE Docker/Podman,

OUR PRODUCT can check all binaries for anomalies in an AI-powered way and securely run them in a lightweight manner. 

# Features

1. ![Classification](diagrams/process_classification_feature.png)
2. ![Monitoring](diagrams/process_monitor_feature.png)
3. ![Trust Score](diagrams/process_trust_score_feature.png)
4. ![Sandbox](diagrams/sandbox_features.png)

# Scenarios

## User Scenario 1: The Security-Conscious Developer

### User:
Alex, a senior software engineer working at Crowdstrike.

### Context & Motivation:
Alex regularly builds and tests code, including third-party libraries and executables
from various sources.
He’s always concerned about inadvertently running something malicious that could
compromise his system or company network.

### Goal:
To safely run all binaries during development without worrying about hidden
malware or system breaches.

### Scenario:

Alex is coding as usual and compiles a newly downloaded open-source library.

As the binary runs, cerberusD automatically detects the new process and analyzes
it in real-time.

The AI-powered anomaly engine flags that the binary attempts to access system files
unrelated to its normal operation.

cerberusD instantly isolates the process inside a lightweight sandbox, preventing
it from making harmful changes to the host OS.

Alex receives a desktop notification showing a security event summary and a
recommendation to review the process.

Upon inspection, he confirms the binary’s suspicious nature and deletes it - all
without any system damage or data loss.

### Outcome:
Alex continues his work uninterrupted while cerberusD silently protects his environment,
catching threats before they cause harm.

## User Scenario 2: The IT Security Administrator

### User:
Bianca, an enterprise IT security administrator for a healthcare organization.

### Context & Motivation:
Bianca oversees hundreds of endpoints and must ensure that no employee systems are
compromised by unverified or malicious processes.

Manual review of every binary is infeasible, and she needs a real-time, autonomous
defense layer.

### Goal:
To automatically detect, analyze, and contain suspicious processes across all
systems without user intervention.

### Scenario:

Employees across the company use their workstations for data processing and analytics.

cerberusD runs silently in the background on every endpoint, continuously monitoring
active processes.

When a malicious process attempts to execute (e.g., a phishing dropper masquerading
as a PDF viewer), cerberusD’s AI anomaly detection identifies irregular memory
usage and network behavior.

The process is instantly virtualized in a secure sandbox, preventing data access
or lateral movement.

Bianca receives an alert in the cerberusD management console with detailed forensics:
process tree, behavior summary, and sandbox logs.

She confirms the threat and remotely quarantines the file, adding its signature
to a blocklist shared across all hosts.

### Outcome:
Bianca’s network remains secure without downtime or manual scanning. cerberusD’s
autonomous protection eliminates threats before they propagate, giving her full
visibility and control over endpoint security.

## Architecture

![architecture_UML](diagrams/UML-v2.1.png)
