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
