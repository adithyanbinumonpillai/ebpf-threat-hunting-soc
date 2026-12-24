# Week 3 - Task 2: Autonomous Remediation

## Overview

This task implements controlled remediation capabilities for the eBPF threat-hunting SOC project:

1. Kernel-level network packet blocking using a TC eBPF program.
2. Controlled process-tree freezing and resumption using Linux process file descriptors (pidfds).

Safety is a core requirement. Process freezing defaults to dry-run mode and requires explicit authorization and process identity validation before taking action.

## 1. Network Packet Blocking

### Implementation

Source file: ebpf/tc_blocker.c

The TC eBPF program uses a BPF hash map named blocked_ips to store IPv4 addresses selected for blocking.

The ingress classifier:

- Checks the destination IPv4 address against the blocklist.
- Returns TC_ACT_SHOT when the destination matches a blocked address.
- Returns TC_ACT_OK when the destination is not blocked.

### Validation

The program was compiled and loaded into the kernel using Clang and bpftool.

Testing was performed on an isolated virtual Ethernet (veth) interface and network namespace, rather than the active SSH network interface.

Validation demonstrated:

- Baseline connectivity before blocking.
- Packet drops after adding the test destination IP to the BPF map.
- Connectivity restoration after removing the IP from the map.

This demonstrated kernel-level packet filtering through the TC eBPF program.

## 2. Process-Tree Freezing

### Implementation

Source file: src/ebpf_pipeline/process_freezer.py

The ProcessFreezer class provides controlled process-tree freezing and resumption.

Safety mechanisms include:

- Dry-run enabled by default.
- Explicit authorization required for a freeze operation.
- Expected process start time required to validate process identity.
- PID validation and protection of PID 1 and the current process's parent chain.
- Process identity and parent relationship revalidation before signaling.
- pidfd-based signaling to reduce PID-reuse risks.
- Descendant-first freezing and parent-first resumption.
- Recovery attempts if a freeze operation fails.
- Retention of failed resume operations so they can be retried.

### Process Discovery Limitation

Process discovery reads information from /proc. The process list can change while it is being scanned. Therefore, discovery is best-effort and is not an atomic snapshot of the process tree. This implementation should not be treated as a guarantee that every concurrently created descendant is contained.

### Testing

Unit tests cover:

- Default dry-run behavior.
- Protected and invalid PIDs.
- Authorization requirements.
- Missing or mismatched process start times.
- Avoiding signals in dry-run mode.
- Retaining failed pidfds for resume retries.

The process-freezer unit tests use mocks. An additional live validation was performed on an isolated test process on 24 December 2026.

Live validation results:
- Created an isolated `sleep` test process.
- Enabled live mode with `dry_run=False`.
- Authorized the operation using the process PID and expected start time.
- Freeze operation returned `status: frozen`.
- Linux process state changed to `T` (stopped).
- Resume operation returned `status: resumed`.
- Linux process state changed to `R` (running).
- No frozen PID remained after resumption.
- The test process was cleaned up successfully.

This validates actual process freezing and resumption. End-to-end autonomous remediation from Kafka detection through n8n to process freezing has not yet been validated.

## 3. Test Results

The project test suite passed:

- Process-freezer tests: 10 passed.
- Full project test suite: 122 passed.

Python syntax compilation also completed successfully for the process-freezer implementation and its tests.

## 4. Files Added

- ebpf/tc_blocker.c - TC eBPF packet-blocking program.
- src/ebpf_pipeline/process_freezer.py - Controlled process-tree freezer.
- tests/test_process_freezer.py - Process-freezer unit tests.
- docs/week3-task2-remediation.md - Task documentation.

The compiled object file (*.o) is a build artifact and should not be committed.
