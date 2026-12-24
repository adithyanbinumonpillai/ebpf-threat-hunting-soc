# Final Project Review
## Project 3: eBPF-Powered Autonomous Threat Hunting SOC

**Review Period:** Week 1 – Week 4
**Final Review Date:** 24 December 2026

This document consolidates the Week 1 and Week 2 mid-project review with the Week 3 and Week 4 technical reviews.


---
# PART 1 - WEEK 1 AND WEEK 2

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


---
# PART 2 - WEEK 3 FINAL TECHNICAL REVIEW

# Week 3 - Final Technical Review

**Project:** eBPF-Powered Autonomous Threat Hunting SOC

## 1. Overview

Week 3 focused on forensic evidence collection, automated remediation capabilities, and kernel-level network packet blocking.

The review distinguishes individual contributions from integrated team contributions.

## 2. Task 3 - Forensic Evidence Collection

The forensic evidence collection capability was implemented to collect and organize security investigation evidence.

Main implementation:
- `scripts/collect_forensic_evidence.py`
- `reports/forensic/forensic-timeline.json`
- `reports/forensic/forensic-timeline.csv`
- `reports/forensic/evidence-manifest.json`
- `reports/forensic/forensic-summary.md`

The implementation generates a forensic timeline, evidence manifest, and investigation summary.

Validation:
- Four dedicated forensic evidence tests passed.
- Full project test suite recorded 126 passing tests.

Limitation:
Remote-access port matches are heuristic indicators and do not independently prove lateral movement.

## 3. Task 2 - Autonomous Remediation

The project includes two remediation capabilities:

### 3.1 TC eBPF Packet Blocker

Source:
- `ebpf/tc_blocker.c`

The TC classifier checks destination IPv4 addresses against a BPF hash map named `blocked_ips`.

Validation results:
- eBPF compilation: Passed.
- ELF eBPF object inspection: Passed.
- Kernel feature verification: Passed.
- Kernel verifier load test: Passed.
- Isolated network interface attachment: Passed.
- Isolated packet-blocking test: Passed.

In an isolated network namespace, baseline connectivity succeeded. After adding the test destination IP to the block map, all three ICMP requests were dropped.

Production/live network interface validation remains untested.

### 3.2 Process Freezer

Source:
- `src/ebpf_pipeline/process_freezer.py`

The ProcessFreezer implementation provides controlled process-tree freezing and resumption.

Safety features include:
- Dry-run enabled by default.
- Explicit authorization.
- Process start-time validation.
- PID and process identity checks.
- pidfd-based signaling.
- Protected process validation.
- Recovery and retry handling.

The implementation and original task contribution were integrated from the team member's work.

An additional isolated live validation was performed on a disposable child process on 24 December 2026.

Results:
- Freeze operation returned `status: frozen`.
- Linux process state changed to `T`.
- Resume operation returned `status: resumed`.
- Linux process state changed to `R`.
- Test process cleanup succeeded.

This validates the component's basic freeze/resume behavior. End-to-end Kafka-to-n8n-to-ProcessFreezer remediation remains unvalidated.

## 4. Testing and Validation

The available project records show:
- Four dedicated forensic evidence tests passed.
- Process Freezer unit tests: 10 passed.
- Full project test suite: 126 passed in the forensic evidence validation record.

The Process Freezer unit tests include mocked safety and process-control scenarios. The separate disposable-process test provides additional live component validation.

## 5. Contribution and Evidence Boundaries

The forensic evidence collection implementation and its documentation were completed as individual project work.

The Process Freezer and TC packet-blocking remediation implementation were integrated from team contributions. The isolated live ProcessFreezer validation and the documented TC blocker validation provide additional project evidence.

These contributions are not represented as exclusively individual implementation work.

## 6. Limitations

- Production network interface packet-blocking validation has not been performed.
- Process discovery is best-effort and is not an atomic process-tree snapshot.
- End-to-end autonomous remediation through Kafka, webhook, and ProcessFreezer has not been validated.
- Remote-access port matches require additional host and authentication evidence.

## 7. Conclusion

Week 3 established forensic evidence collection and documented validation of kernel-level packet blocking and controlled process remediation components.

The forensic collection tests passed, the TC blocker passed its isolated functional test, and the ProcessFreezer component successfully froze and resumed a disposable test process.

The remaining work is end-to-end integration validation and production-environment testing.

## 8. Evidence References

- `docs/forensic-evidence-collection.md`
- `docs/tc-packet-blocker-validation.md`
- `docs/week3-task2-remediation.md`
- `scripts/collect_forensic_evidence.py`
- `tests/test_forensic_evidence.py`
- `tests/test_process_freezer.py`
- `reports/forensic/`

## 9. Task 1 - Authenticated n8n SOAR Webhook Dispatch

The webhook dispatcher contribution was integrated from Shihad's team work.

The dispatcher sends alert data to a configured webhook endpoint using an HTTP POST request. It includes the alert identifier and the `X-SOC-Webhook-Token` header. Its implementation handles missing configuration, delivery failures, and successful HTTP responses.

The dispatcher reports successful delivery for a 2xx response. However, sending a token header does not by itself prove that the receiving n8n workflow validates that token. Receiver-side token validation remains unverified.

The five successful webhook deliveries documented in the Week 4 adversarial evaluation are reported separately and do not establish actual operating-system remediation.

This is an integrated team contribution and is not claimed as individual implementation work.

## 10. Additional Week 3 Evidence

- `src/ebpf_pipeline/webhook_dispatcher.py`
- `tests/test_webhook_dispatcher.py`
- `docs/week3-task2-remediation.md`


---
# PART 3 - WEEK 4 FINAL TECHNICAL REVIEW

# Week 4 - Final Technical Review

**Project:** eBPF-Powered Autonomous Threat Hunting SOC

## 1. Overview

Week 4 focused on behavioral threat detection, MITRE ATT&CK mapping, controlled adversarial evaluation, and SOAR webhook integration.

The review records implemented capabilities, automated test results, and the actual boundaries of integration validation.

## 2. Task 3 - Threat Detection Engineering

Three behavioral detection capabilities were implemented.

### 2.1 Fileless Malware Detection

**Detection ID:** EBPF-FILELESS-001

The detector identifies suspicious fileless execution by correlating successful `memfd_create` events with subsequent process execution events.

Correlation considers host identity, PID, process start time, file descriptor, execution lineage where available, and timestamps.

Alert characteristics:
- Correlated memfd creation and execution: High severity, 0.95 confidence, risk score 90.
- Uncorrelated memfd path: Medium severity, 0.80 confidence, risk score 70.

The detector does not assume that `/dev/fd/N` execution alone proves malicious activity.

### 2.2 Process Memory Injection Detection

**Detection ID:** EBPF-MEMORY-001

The detector monitors:
- `ptrace` attach and seize operations.
- `ptrace` POKETEXT and POKEDATA memory writes.
- `process_vm_writev` memory writes.

Successful memory-writing operations generate alerts based on the available evidence and correlation context.

Direct ptrace memory-writing detections can map to MITRE ATT&CK T1055.008.

The detector does not incorrectly attribute `process_vm_writev` activity to the ptrace technique.

### 2.3 Privilege Escalation Detection

**Detection ID:** EBPF-PRIV-001

The detector identifies successful UID-changing syscalls where a non-root caller requests an effective UID of zero.

It records the distinction between a requested credential change and a confirmed post-operation credential transition.

The alert explicitly indicates that post-operation effective UID confirmation is unavailable.

## 3. MITRE ATT&CK Mapping

The project includes a static MITRE mapping component.

Supported examples include:
- Unix shell execution: T1059.004 candidate mapping.
- Python execution: T1059.006 candidate mapping.
- Direct ptrace memory writing: T1055.008.

General process mappings are low-confidence candidates and require contextual validation.

Fileless memfd execution, process_vm_writev, and requested UID transitions are not assigned unsupported MITRE techniques by these detectors.

The existence of a mapping rule does not prove that every detector alert is automatically enriched. Alert-level integration requires separate validation.

## 4. Automated Testing

Targeted detector test results:

| Test Module | Passed |
|---|---:|
| Fileless detection | 18 |
| Memory injection detection | 17 |
| Privilege escalation detection | 14 |
| **Total** | **49** |

The complete project regression suite recorded:

**126 tests passed.**

The automated tests cover event correlation, syscall success and failure handling, process identity, timestamps, false-positive prevention, and MITRE attribution boundaries.

These results represent software test validation, not production-scale detection accuracy.

## 5. Task 2 - Adversarial Simulation and SOAR Evaluation

The controlled synthetic evaluation covered three scenarios:

1. Fileless execution.
2. Process memory injection.
3. Privilege escalation.

Recorded results:
- Synthetic scenarios detected: 3/3.
- Detection rate in this simulation: 100%.
- Average local detector processing time: 0.2445 ms.

These measurements apply only to the configured synthetic scenarios.

### Webhook Evaluation

Five consecutive webhook requests were successfully delivered to the configured n8n workflow.

Recorded results:
- Successful webhook requests: 5/5.
- Average HTTP response time: 520.882 ms.
- Workflow response: `completed: true`.

The workflow returned a simulated remediation confirmation. The HTTP response time does not measure actual operating-system remediation.

The test used a temporary token header, but token validation was not demonstrated.

## 6. Process Remediation Validation Boundary

A separate isolated test validated the ProcessFreezer component using a disposable child process.

The process was successfully frozen, its stopped state was observed, and it was subsequently resumed with its running state observed.

This component-level validation does not establish a complete autonomous remediation workflow from Kafka detection through n8n to ProcessFreezer.

## 7. Contributions and Integration Boundaries

The Week 4 adversarial evaluation and remediation workflow contributions were integrated from team work.

The threat detection engineering and its documented testing results are included as the individual work covered by this report.

Merged team contributions are identified separately and are not represented as exclusively individual implementation work.

## 8. Limitations

- Synthetic detection results do not establish production detection precision or recall.
- No production-scale false-positive benchmark has been established.
- Some detections intentionally remain unmapped to avoid unsupported MITRE attribution.
- End-to-end Kafka-to-webhook-to-ProcessFreezer remediation remains unvalidated.
- The n8n remediation response was simulated.
- External threat-intelligence feed ingestion and enrichment are not demonstrated by the available evidence.
- Production network packet-blocking validation remains outstanding.

## 9. Recommendations

1. Validate detection using controlled live telemetry.
2. Add post-operation credential telemetry.
3. Improve MITRE enrichment while retaining confidence requirements.
4. Validate authentication and token verification in the SOAR workflow.
5. Test end-to-end remediation with disposable processes in an isolated environment.
6. Measure precision, recall, and false-positive rates using a documented dataset.
7. Integrate validated external threat-intelligence sources in future development.

## 10. Conclusion

Week 4 delivered three behavioral threat detection capabilities, MITRE mapping logic, automated test coverage, and controlled SOAR webhook evaluation.

All 49 targeted detector tests and the recorded 126-test project regression suite passed.

The synthetic evaluation detected all three configured scenarios, and five webhook requests were successfully delivered. Separate testing also validated basic ProcessFreezer freeze and resume functionality.

The evidence demonstrates a validated behavioral detection foundation and webhook integration, while fully autonomous end-to-end remediation and production-scale effectiveness remain areas for further validation.

## 11. Evidence References

- `docs/week4-task2-adversarial-evaluation.md`
- `docs/week4-task3-threat-intelligence-engineering-report.md`
- `reports/week4-task2-results.json`
- `tests/test_fileless_detection.py`
- `tests/test_memory_injection_detection.py`
- `tests/test_privilege_escalation_detection.py`
- `src/ebpf_pipeline/mitre_mapper.py`
- `src/ebpf_pipeline/behavioral_engine.py`

## 12. Task 1 - SOC Investigation Dashboard and Grafana Integration

The SOC dashboard and Grafana integration were integrated from Shihad's team contribution.

The dashboard implementation in `scripts/soc_dashboard.py` includes a Kafka consumer, event counters, MITRE tactic and technique summaries, a live telemetry table, event details, Kafka status, and an HTTP data endpoint. It retains up to 1,000 events and refreshes the browser view periodically.

The bridge in `scripts/kafka_to_grafana.py` consumes Kafka events, applies behavioral detection and MITRE mapping, and writes an event feed for Grafana. Its configured Kafka address and the dashboard's default Kafka address are different and require deployment configuration alignment.

The evidence distinguishes simulated dashboard test events from a recorded live-feed artifact:
- `evidence/grafana-dashboard-events.json` identifies simulated test events.
- `evidence/grafana-live-events.json` records a live Tetragon/Kafka feed mode and its captured event summary.
- `evidence/ebpf-soc-investigation-dashboard.json` contains the Grafana dashboard configuration.

The available artifacts do not establish that the complete dashboard, Kafka bridge, and Grafana deployment were running together as a live end-to-end system in the current Ubuntu environment. The dashboard configuration also references a separate event-feed address that must be aligned with the deployment.

This is an integrated team contribution and is not claimed as individual implementation work.

## 13. Additional Week 4 Evidence

- `scripts/soc_dashboard.py`
- `scripts/kafka_to_grafana.py`
- `evidence/ebpf-soc-investigation-dashboard.json`
- `evidence/grafana-dashboard-events.json`
- `evidence/grafana-live-events.json`
