# Final Threat Hunting Architecture
## Project 3: eBPF-Powered Autonomous Threat Hunting SOC

**Review Period:** Week 1 – Week 4
**Date:** 24 December 2026

## 1. Architecture Overview

The project collects Linux kernel telemetry through Tetragon and eBPF policies. Events are normalized and distributed through Apache Kafka. Downstream components perform process correlation, behavioral detection, MITRE ATT&CK candidate mapping, alert delivery, dashboard presentation, and forensic evidence collection.

This document describes the logical architecture. It does not claim that all components have been validated as one continuously running end-to-end deployment.

## 2. Logical Architecture Diagram

```mermaid
flowchart TD
 A[Linux Host] --> B[Tetragon eBPF Telemetry]
 C[Tetragon Policies] --> B
 B --> D[JSON Events]
 D --> E[Python Normalizer]
 E --> F[Kafka Producer]
 F --> G[(Apache Kafka)]
 G --> H[Kafka Consumers]
 H --> I[CEP Correlation]
 H --> J[Behavioral Detection]
 J --> K[Fileless Detection]
 J --> L[Memory Injection Detection]
 J --> M[Privilege Escalation Detection]
 I --> N[MITRE ATT&CK Mapper]
 J --> N
 N --> O[Webhook Dispatcher]
 O --> P[n8n SOAR]
 P -. Not end-to-end validated .-> Q[Process Freezer]
 R[TC eBPF Packet Blocker] -. Separate component .-> A
 G --> S[SOC Dashboard]
 G --> T[Kafka Grafana Bridge]
 T --> U[Grafana]
 B -.-> V[Forensic Evidence Collector]
 G -.-> V
 V --> W[Evidence Manifest and Timeline]
```

## 3. Component Responsibilities

### Kernel Telemetry
- Tetragon observes selected process execution, file access, and network activity.
- eBPF policies define monitored event categories.
- Deployment helpers: `scripts/start-tetragon.sh` and `scripts/stream-tetragon.sh`.

### Normalization and Streaming
- `normalizer.py` converts source events into a consistent schema.
- `producer.py` publishes normalized events to Kafka.
- `consumer.py` consumes events from Kafka.

### Correlation and Detection
- `cep.py` performs process-tree event correlation.
- `behavioral_engine.py` coordinates behavioral detection.
- Fileless, memory-injection, and privilege-escalation modules detect selected suspicious behavior.

### MITRE ATT&CK Mapping
- `mitre_mapper.py` maps supported process and syscall patterns to candidate ATT&CK techniques.
- Candidate mappings are investigative leads, not proof of malicious activity.

### Response and Enforcement
- `webhook_dispatcher.py` sends configured alerts to an external webhook endpoint.
- n8n provides the SOAR integration point.
- `process_freezer.py` provides process freeze and resume functionality.
- `ebpf/tc_blocker.c` provides a separate TC eBPF packet-blocking component.
- Component-level tests do not prove complete autonomous detection-to-remediation integration.

### Dashboard and Forensics
- `scripts/soc_dashboard.py` provides a SOC investigation dashboard.
- `scripts/kafka_to_grafana.py` bridges Kafka events to a Grafana-readable feed.
- `scripts/collect_forensic_evidence.py` collects available forensic artifacts and generates timeline and manifest outputs.
eed.

- `scripts/collect_forensic_evidence.py` collects available forensic artifacts and generates timeline and manifest outputs.

## 4. Validation Boundaries

Component-level evidence includes:

- Tetragon event observation on an Ubuntu Linux host.
- Sample Kafka producer and consumer validation.
- MITRE mapping, CEP, and behavioral detection tests.
- Forensic evidence collection tests and generated artifacts.
- Isolated TC packet-blocker functional validation.
- Isolated ProcessFreezer freeze and resume validation.
- Synthetic adversarial detection and webhook delivery evaluation.
- Dashboard and Grafana configuration and event-feed artifacts.

The following are not claimed as fully validated end-to-end capabilities:

- Continuous live Tetragon-to-Kafka-to-detection operation.
- Simultaneous live operation of Kafka, dashboard, bridge, and Grafana.
- Complete Kafka-to-n8n-to-ProcessFreezer autonomous remediation.
- Production network enforcement on a live interface.

## 5. Source References

- `policies/`
- `src/ebpf_pipeline/`
- `scripts/`
- `ebpf/tc_blocker.c`
- `docs/week1-task1.md`
- `docs/week1-task2.md`
- `docs/week2-mid-project-review.md`
- `docs/week3-final-review.md`
- `docs/week4-final-review.md`

## 6. Conclusion

The architecture brings together kernel telemetry, event streaming, behavioral threat detection, MITRE ATT&CK candidate mapping, response components, investigation dashboards, and forensic evidence collection.

The implementation and validation evidence establish a component-level threat hunting foundation. Full autonomous end-to-end operation and production deployment remain explicit validation objectives.
