# Architecture

## 1. High-Level Architecture

The system follows a Hub-and-Spoke architecture (also known as a Star topology),
designed to decouple data collection, analysis, and enforcement logic.
The core orchestration is handled by a central Daemon, which manages state and
facilitates Inter-Process Communication (IPC) between specialized components.

## 2. Component Definition

The system is comprised of five distinct functional modules:
- The Monitor (Data Plane): An eBPF-based probe operating in kernel space.
Its primary responsibility is low-overhead telemetry, intercepting syscalls and process
metadata without disrupting the target application's execution flow.

- The Daemon (Control Plane/Hub): The central orchestrator. It acts as the
"source of truth" for the system state, routing data from the Monitor to the Evaluator,
and instructions from the Evaluator to the Sandbox.

- The Trust Score Evaluator (Analysis Engine): A logic component that consumes
telemetry streams. It utilizes an ensemble, including a clustering algorithm and an isolation forest, to calculate dynamic anomaly scores in an unsupervised manner, based on syscall frequency and other metrics.

- The Sandbox (Enforcement Engine): A policy enforcer that dynamically adjusts
process privileges. It applies graduated restrictions (e.g., reducing capabilities, limiting filesystem access)
proportional to the calculated anomaly score.

- The CLI (User Interface): A stateless client that queries the Daemon to display
the real-time status of sandboxed applications and intervention logs.

## 3. Data Flow

Collection: The Monitor intercepts syscalls and forwards distinct events to the Daemon.

Analysis: The Daemon aggregates these events and pushes batches to the Trust Score Evaluator.

Decision: The Evaluator returns a score. If the score exceeds a defined threshold, the Daemon signals the Sandbox.

Enforcement: The Sandbox applies the necessary constraints to the target process.

## 4. Architectural Decisions & Rationale

Decision: Centralized Daemon (Hub-and-Spoke Pattern)

Context: We required a method to connect a high-throughput kernel component (Monitor)
with a computationally intensive analysis component (Evaluator) and a security-critical
enforcement component (Sandbox).

The Decision: We elected to use the Daemon as the centralized message broker and
state manager, rather than allowing components to communicate directly with one
another (Mesh topology).

Justification:
- Decoupling: By routing everything through the Daemon, the Monitor does not need
to know how the Evaluator works. If we want to change the clustering algorithm later,
we only update the Evaluator; the Monitor remains untouched.

- Security boundaries: The Sandbox runs with high privileges (to restrict other processes).
The Evaluator deals with complex parsing and is prone to bugs.
By separating them via the Daemon, a crash in the Evaluator does not compromise the security enforcement mechanisms.

- Concurrency Management: The Daemon serializes state updates, preventing race
conditions where the CLI might read the status of a process while the Sandbox is
in the middle of restricting it.

## 5. Final Product vs Initial Vision

The current version includes most of the features described in the initial vision of the project, as well as mostly the same architecture. Here are the main differences:

- Due to time constraints, we decided to use kernel cgroups instead of adding a layer of virtualization between anomalous processes and the OS, as described initially. This only allows for limiting resources of the process like CPU and memory, not complete isolation.

- From an architectural point of view, the initial daemon has seen part of its functionality delegated to a separate entity - the monitor. After implementing eBPF into our pipeline for metric collection, we noticed the need to split the daemon into 2 parts, one running in user space and another in kernel space.

- New features include a CLI to allow the user to more easily interact with the sandbox: they can now see and decide to unthrottle any anomalous processes found by our scoring engine.

## 6. Helpful diagrams

# System Diagram

![System Diagram](diagrams/system_context.drawio.png)

# Container Diagram

![Container Diagram](diagrams/container_diagram.drawio.png)

# Component Diagram

![Component Diagram](diagrams/component_diagram.drawio.png)

## 7. Non-Functional Requirements & Architectural Solutions
### 1. Portability & Compatibility

Requirement: The system must be deployable across different Linux distributions,
provided they meet a minimum kernel version requirement (supporting eBPF),
without requiring recompilation of source code on the target machine.

Architectural Solution:
eBPF: We utilize modern eBPF library features (like libbpf) which allow
the kernel probes to be portable across different kernel versions.
The Monitor component abstracts kernel structure offsets, ensuring the application
works on Ubuntu, Fedora, or Arch as long as the kernel supports the necessary BPF hooks.

### 2. Latency (Reaction Time)

Requirement: The system must detect and act upon a malicious process within 300
ms of the anomaly threshold being crossed.

Architectural Solution:
High-Performance IPC: The communication between the Monitor (Kernel) and
Daemon (User Space) uses eBPF Ring Buffers, which are significantly faster than
standard pipes or sockets.

In-Memory Processing: The Trust Score Evaluator maintains the "clustering model" in memory.
It does not need to query a disk-based database to calculate a score, allowing
for near-instantaneous inference times to meet the 300ms deadline.

### 3. Resource Efficiency (CPU Budget)

Requirement: The entire CerberusD suite must not exceed X% of total CPU usage (typically < 2-5%)
to avoid impacting the performance of the user's workload.

Architectural Solution:
Event Filtering in Kernel: The Monitor (eBPF) applies early filtering.
It does not forward every syscall to the Daemon; it only forwards relevant aggregation
counters or specific security-sensitive events. This drastically reduces the context
switching and serialization cost, keeping CPU usage low.

### 4. Accuracy

Graduated Response (The Sandbox): The architecture supports "soft enforcement."
Instead of immediately killing a process (binary decision), the Sandbox uses
Linux Cgroups to apply partial restrictions (throttling) first.
This mitigates the impact if a normal process is accidentally flagged (fail-safe design).
