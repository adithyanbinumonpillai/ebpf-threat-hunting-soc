# Mid-Project Review
## Project 3: eBPF-Powered Autonomous Threat Hunting SOC

**Date:** 03 December 2026
**Review period:** Week 1 and Week 2

---

## 1. Project Overview

The project aims to build an eBPF-powered Security Operations Center
(SOC) pipeline to collect Linux kernel telemetry, correlate process
activity, detect suspicious behavior, and map events to MITRE ATT&CK.

## 2. Week 1 – Foundation and Telemetry Pipeline

### Task 1: eBPF Telemetry Deployment

- Deployed Tetragon v1.8.0 on Ubuntu Server 24.04.5.
- Used Linux kernel BTF for eBPF observability.
- Configured process execution and exit monitoring.
- Configured selected sensitive-file monitoring.
- Configured outgoing TCP connection tracing.
- Captured live process and network events.

Evidence:
- `evidence/task1-events.txt`
- `evidence/environment.txt`
- `evidence/tetragon-startup.log`

### Task 2: Kafka Telemetry Streaming

Implemented the pipeline architecture:

Tetragon -> JSON Lines -> Python Normalizer -> Kafka Producer
-> Kafka Broker -> `ebpf-events` Topic -> Kafka Consumer

Features include event normalization, asynchronous publishing,
gzip compression, batching, process-based partition keys,
and Kafka consumer support.

Validation:
- Kafka topic creation was verified.
- Producer and consumer were tested using sample events.
- Three sample events were published and consumed during
  the initial validation.

Full live Tetragon-to-Kafka integration still requires
end-to-end validation in the current environment.

### Task 3: MITRE ATT&CK Mapping

Implemented syscall and process-event mapping to MITRE ATT&CK.

Examples:
- Unix shell: T1059.004
- Python: T1059.006
- Ptrace: T1055.008

Mappings are candidate classifications and require context;
they do not independently prove malicious activity.

---

## 3. Week 2 – Threat Hunting and Detection

### Task 1: Complex Event Processing (CEP)

Implemented a Python CEP engine to correlate kernel events into
continuous process execution trees.

Capabilities:
- Process and parent-process correlation.
- Handling parent events arriving later.
- Duplicate event handling.
- Circular parent relationship rejection.

The CEP implementation includes automated unit tests.

### Task 2: Behavioral Anomaly Detection

Implemented detection components for:
- Fileless execution.
- Memory injection.
- Privilege escalation.
- Suspicious process behavior correlation.

These are implemented detection components. A separately trained
machine-learning model has not yet been verified.

### Task 3: Sigma Threat Hunting Rules

Created four Sigma rules:
- ebpf_fileless_execution.yml
- ebpf_memfd_creation.yml
- ebpf_privilege_escalation.yml
- ebpf_memory_injection.yml

Validation using synthetic test events:
- 6 events processed.
- 6 matches across 4 rules.

These are synthetic test results, not live attack detections.

---

## 4. Software Test Results

Latest recorded Python test run:
- 104 tests passed.

Sigma validation:
- 6 synthetic events processed.
- 6 matches across 4 rules.

Tetragon:
- Tetragon v1.8.0 container running.
- Live process execution event captured.
- Live TCP connection event captured.

---

## 5. Live Process-to-Socket Demonstration

A live test was performed using:

`curl -I --max-time 10 https://example.com`

The request returned HTTP/2 200.

Tetragon captured:
- Process: `/usr/bin/curl`
- PID: 1838
- Parent process: `/bin/bash`
- Kernel function: `tcp_connect`
- Protocol: TCP
- Source: `192.168.1.7:33242`
- Destination: `172.66.147.243:443`
- Policy: `monitor-network-activity-outside-cluster-cidr-range`

This demonstrates live Tetragon visibility into a process-associated
TCP connection.

Note: Persistent process-to-socket mapping in the Python analytics
pipeline remains to be validated.

---

## 6. Mid-Project Review Criteria

### eBPF Kernel Telemetry
Status: Demonstrated.

Tetragon captured live process execution and TCP connection events.

### Process Execution Trees
Status: Implemented and unit-tested.

The CEP engine supports process-parent correlation. A live
end-to-end process-tree demonstration remains to be recorded.

### Process-to-Socket Mapping
Status: Live Tetragon event demonstrated.

Persistent mapping in the Python analytics pipeline remains
to be validated.

### Behavioral Anomaly Detection
Status: Detection components implemented.

Separate machine-learning model training has not yet been verified.

### CPU Overhead
Status: Not benchmarked.

CPU usage with Tetragon inactive and active still needs measurement.
No claim of zero or negligible overhead is made.

---

## 7. Limitations and Next Steps

1. Measure CPU usage with Tetragon inactive and active.
2. Demonstrate the CEP process tree using captured events.
3. Validate persistent process-to-socket mapping in the Python pipeline.
4. Verify whether a separately trained behavioral model is required.
5. Validate the complete live Tetragon-to-Kafka-to-detection pipeline.
6. Organize supporting logs, test results, and screenshots.

---

## 8. Conclusion

During Week 1 and Week 2, the project established the eBPF telemetry
foundation, Kafka streaming components, MITRE ATT&CK mapping,
Python CEP engine, behavioral detection components, and Sigma rules.

The current review records software test results and a live
Tetragon process-to-socket demonstration.

Outstanding measurements and end-to-end validations are identified
as next steps rather than reported as completed.
