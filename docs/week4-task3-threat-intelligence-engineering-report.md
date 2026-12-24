# Week 4 Task 3 – Threat Intelligence Engineering Report

**Project:** eBPF-Powered Autonomous Threat Hunting SOC  
**Date:** 24 December 2026  
**Scope:** eBPF detection signatures, MITRE ATT&CK mapping, detection effectiveness, and SOAR playbook evaluation.

---

## 1. Executive Summary

This report evaluates three behavioral threat detection capabilities implemented in the eBPF-powered SOC pipeline:

1. Fileless malware detection.
2. Process memory injection detection.
3. Privilege escalation detection.

The evaluation covers detection logic, event correlation, MITRE ATT&CK mapping, automated test results, and the available SOAR playbook validation evidence.

The three detector test modules completed successfully with 49 tests passed. The complete project regression suite also passed with 126 tests.

These results demonstrate successful automated validation of the implemented detection logic. They do not establish production-level detection accuracy or fully autonomous end-to-end remediation.

## 2. Detection Architecture

The detection workflow uses normalized eBPF/Tetragon telemetry as input to Python-based behavioral detection components.

The main stages are:

1. Collect process and syscall telemetry.
2. Normalize incoming events.
3. Extract process identity, syscall arguments, return values, and timestamps.
4. Correlate related events using host, PID, process start time, execution identifiers, and timestamps where available.
5. Generate structured security alerts.
6. Map supported detections to MITRE ATT&CK.
7. Forward alerts through the configured webhook/SOAR integration.

The detection utilities provide consistent alert fields, including detection ID, severity, confidence, risk score, process context, evidence, and MITRE information.

## 3. eBPF Detection Signatures

### 3.1 Fileless Malware Detection

**Detection ID:** EBPF-FILELESS-001

**Primary telemetry:**
- Successful `memfd_create` system calls.
- Process execution events involving `/dev/fd/N`.
- Process execution paths containing `/memfd:`.

**Detection logic:**

The detector tracks successful `memfd_create` calls and correlates the returned file descriptor with a subsequent execution event.

Correlation uses process identity, host, process start time, execution lineage where available, file descriptor, and event timestamps.

An execution through `/dev/fd/N` is not treated as sufficient evidence by itself. The detector requires matching creation evidence for this correlated detection path.

A `/memfd:name` execution path can produce a separate medium-severity alert without matching creation evidence.

**Alert characteristics:**

| Condition | Severity | Confidence | Risk score |
|---|---|---:|---:|
| Correlated memfd creation and execution | High | 0.95 | 90 |
| Uncorrelated memfd path | Medium | 0.80 | 70 |

**MITRE ATT&CK:**

No specific MITRE technique is assigned by this detector. Memfd execution alone does not establish reflective code loading.

**Limitations:**
- Detection depends on the availability and quality of relevant syscall and process execution telemetry.
- Missing or invalid timestamps can prevent correlation.
- The detection does not independently prove malicious intent.

### 3.2 Process Memory Injection Detection

**Detection ID:** EBPF-MEMORY-001

**Primary telemetry:**
- `ptrace` attach and seize operations.
- `ptrace` POKETEXT and POKEDATA operations.
- `process_vm_writev` operations.

**Detection logic:**

The detector tracks successful ptrace attachment operations and identifies successful memory-writing operations.

A successful ptrace memory write can generate an alert directly. A preceding ptrace attachment can provide additional correlation evidence.

A successful `process_vm_writev` operation with a positive number of bytes written can also generate an alert. It is not incorrectly attributed to the ptrace technique.

**Alert characteristics:**

| Condition | Severity | Confidence | Risk score |
|---|---|---:|---:|
| Correlated ptrace activity and memory write | Critical | 0.98 | 98 |
| Memory write without matching attachment evidence | High | 0.85 | 85 |

**MITRE ATT&CK:**

Direct ptrace memory-writing detections are mapped to:

- Tactic: Defense Evasion (TA0005)
- Technique: Process Injection: Ptrace System Calls (T1055.008)

`process_vm_writev` detections do not claim the ptrace technique.

**Limitations:**
- Memory-writing activity is suspicious but does not alone prove malicious intent.
- Correlation depends on reliable process identity and event timestamps.
- Additional context is required to distinguish legitimate debugging or instrumentation from malicious injection.

### 3.3 Privilege Escalation Detection

**Detection ID:** EBPF-PRIV-001

**Primary telemetry:**
- `setuid`
- `setreuid`
- `setresuid`

**Detection logic:**

The detector looks for successful UID-changing system calls where a non-root caller requests an effective UID of zero.

It ignores unsuccessful syscalls, root callers, unrelated UID changes, unchanged effective UID values, and malformed arguments.

**Alert characteristics:**

| Severity | Confidence | Risk score |
|---|---:|---:|
| Medium | 0.75 | 65 |

**MITRE ATT&CK:**

The detector does not assign a specific MITRE technique because a successful syscall and requested UID transition do not independently confirm that the effective credentials actually changed.

The alert evidence explicitly records:

- `credential_transition_confirmed: false`
- `post_operation_euid: null`
- `post_operation_credentials_available: false`

**Limitations:**

Post-operation credential telemetry is required to confirm an actual privilege transition.

## 4. MITRE ATT&CK Mapping Assessment

The project includes a static MITRE mapping component for supported process and syscall indicators.

Examples include:

| Indicator | MITRE tactic | Technique | Mapping status |
|---|---|---|---|
| Unix shell execution | Execution (TA0002) | T1059.004 | Candidate |
| Python execution | Execution (TA0002) | T1059.006 | Candidate |
| Direct ptrace memory write | Defense Evasion (TA0005) | T1055.008 | Supported detector mapping |
| Fileless memfd execution | Not assigned | Not assigned | Unmapped |
| process_vm_writev | Not assigned by this detector | Not assigned | Unmapped |
| Requested UID transition | Not assigned | Not assigned | Unmapped |

The static mapper marks its general process mappings as candidates with low confidence and requires additional context.

A candidate mapping must not be interpreted as confirmation of malicious behavior.

The detector alerts and the static mapper are separate components. The presence of a mapping rule does not establish that every generated detector alert is automatically enriched with that mapping. Integration and alert-level enrichment require separate validation.

## 5. Automated Detection Validation

The following targeted detector test suites were executed:

| Test module | Tests passed |
|---|---:|
| Fileless detection | 18 |
| Memory injection detection | 17 |
| Privilege escalation detection | 14 |
| **Total** | **49** |

**Result:** 49 passed, 0 failed.

The tests cover:
- Successful and failed syscall handling.
- Event correlation.
- Different hosts and process start times.
- Expired correlation windows.
- Invalid and generated timestamps.
- Incorrect file descriptors and execution identifiers.
- False-positive prevention.
- Process context in generated alerts.
- Correct MITRE attribution boundaries.

The complete project regression suite was also executed.

**Full regression result:** 126 passed in 0.54 seconds.

These are automated software tests using test inputs and fixtures. They are not a measurement of production detection precision, recall, or false-positive rates.

## 6. SOAR Playbook Effectiveness

The available Week 4 adversarial evaluation report records three controlled synthetic scenarios:

- Fileless execution.
- Process memory injection.
- Privilege escalation.

The behavioral detection simulation reported:

| Metric | Result |
|---|---:|
| Synthetic scenarios detected | 3/3 |
| Detection rate in this simulation | 100% |
| Average local detector processing time | 0.2445 ms |

These figures apply only to the controlled synthetic simulation.

The generated alerts in this evaluation had null MITRE mappings. In particular, the synthetic privilege escalation scenario did not confirm an actual credential transition.

### Webhook delivery

The evaluation recorded five successful n8n webhook requests.

| Metric | Result |
|---|---:|
| Successful webhook requests | 5/5 |
| Average response time | 520.882 ms |
| Workflow response | `completed: true` |

The workflow returned a simulated remediation confirmation. The evaluation did not demonstrate that an operating-system process was actually isolated or terminated.

The token header was sent, but token validation was not demonstrated in the n8n workflow.

### Actual process remediation validation

A separate controlled validation of the ProcessFreezer component used a disposable child process.

The test demonstrated:
- The child process could be frozen.
- Its stopped state was observed.
- The process could be resumed.
- Its running state was observed.
- The disposable process was cleaned up.

This was an isolated component validation. It did not establish an end-to-end autonomous remediation path from Kafka detection through the webhook workflow to ProcessFreezer.

Therefore, the evidence supports successful synthetic detection, webhook delivery, and separate process-freezer functionality testing. It does not support a claim of fully integrated autonomous SOAR isolation.

## 7. Effectiveness and Limitations

### Strengths

- Multiple syscall-based behavioral detection signatures are implemented.
- Fileless execution detection uses file descriptor and process correlation.
- Memory injection detection distinguishes ptrace writes from process_vm_writev.
- Privilege escalation detection avoids claiming an unverified credential transition.
- Correlation checks reduce incorrect event associations.
- Alert records include severity, confidence, risk score, evidence, and process context.
- Automated detector and project regression tests pass.

### Limitations

- No production-scale precision, recall, or false-positive benchmark has been established.
- Synthetic scenario results do not represent live adversarial detection performance.
- Some detections intentionally remain unmapped to avoid unsupported MITRE attribution.
- Candidate MITRE mappings require contextual validation.
- The n8n workflow's remediation response was simulated.
- End-to-end Kafka-to-webhook-to-process-freezer remediation remains unvalidated.
- External threat-intelligence feed ingestion and enrichment are not demonstrated by the evidence evaluated in this report.
- Production interface validation of the packet-blocking component remains outside the validated scope.

## 8. Recommendations

1. Validate detector behavior with controlled, isolated live telemetry.
2. Add post-operation credential telemetry to confirm privilege transitions.
3. Improve MITRE enrichment while retaining confidence and evidence requirements.
4. Validate authentication and token verification in the SOAR webhook workflow.
5. Integrate ProcessFreezer only through an explicitly authorized, isolated, and allowlisted remediation path.
6. Test the complete alert-to-remediation workflow using disposable processes in a controlled lab.
7. Evaluate precision, recall, false positives, and performance using a documented test dataset.
8. Add validated threat-intelligence enrichment sources in a future development phase.

## 9. Conclusion

The project implements three behavioral eBPF threat detection capabilities covering fileless execution, process memory injection, and privilege escalation.

The targeted detector tests passed 49 out of 49 cases, and the complete project regression suite passed 126 out of 126 tests.

The available adversarial simulation demonstrated detection of all three configured synthetic scenarios and successful webhook delivery. A separate isolated test also validated the basic freeze and resume behavior of the ProcessFreezer component.

However, fully autonomous end-to-end remediation, production-scale detection effectiveness, and external threat-intelligence feed integration have not been established by the evidence reviewed.

The implementation therefore demonstrates a validated foundation for behavioral threat hunting and SOAR integration, with clearly identified areas for further live validation and integration.

---

**Evidence references:**
- `tests/test_fileless_detection.py`
- `tests/test_memory_injection_detection.py`
- `tests/test_privilege_escalation_detection.py`
- Full project pytest regression result: 126 passed
- `docs/week4-task2-adversarial-evaluation.md`
- `reports/week4-task2-results.json`
- `docs/week3-task2-remediation.md`
- `src/ebpf_pipeline/detection_utils.py`
- `src/ebpf_pipeline/mitre_mapper.py`
- `src/ebpf_pipeline/behavioral_engine.py`
