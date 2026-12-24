# Week 4 Task 2: Simulated Adversarial Engagement and SOAR Evaluation

## Objective
Evaluate the SOC behavioral detection pipeline using controlled synthetic adversarial telemetry and measure detection and SOAR webhook response times.

## Environment
- Local isolated Ubuntu development VM.
- Existing eBPF behavioral detection engine.
- Local n8n workflow connected through the production webhook.
- No external systems or production hosts targeted.

## Behavioral Detection Results

| Scenario | Result |
|---|---|
| Fileless execution (memfd_create followed by memory-backed execution) | Detected |
| Process memory injection (process_vm_writev) | Detected |
| Privilege escalation (setresuid requesting effective UID 0) | Detected |

- Total scenarios: 3
- Successful detections: 3
- Detection rate: 100%
- Average local detection processing time: 0.2445 ms

## SOAR Webhook Evaluation

The project webhook dispatcher was tested against the published local n8n production workflow.

Five consecutive webhook requests were successfully delivered.

| Test | Response time |
|---|---:|
| 1 | 628.530 ms |
| 2 | 990.507 ms |
| 3 | 439.419 ms |
| 4 | 426.121 ms |
| 5 | 119.832 ms |

- Successful webhook deliveries: 5/5
- Average webhook response time: 520.882 ms
- n8n workflow execution: Successful
- Workflow response: completed: true
- Remediation action: Simulated confirmation response

The measured response time represents the HTTP request/response round trip through the n8n workflow. It is not a measurement of actual operating-system process remediation.

The webhook test used a temporary token header. The n8n workflow was not configured to validate that token.

## Evidence
- Detection results: reports/week4-task2-results.json
- Detection and SOAR evaluation: docs/week4-task2-adversarial-evaluation.md

## Conclusion
All three controlled synthetic adversarial scenarios were successfully detected, achieving a 100% detection rate with an average local detection processing time of 0.2445 ms.

The published n8n production webhook successfully received all five test alerts, with an average HTTP response time of 520.882 ms. The workflow returned a simulated remediation completion response.

Actual operating-system remediation and its completion time have not yet been validated. The results therefore demonstrate successful detection and SOAR webhook integration, rather than fully verified autonomous remediation.
