# Week 4 Task 2: Simulated Adversarial Engagement and SOAR Evaluation

## Objective
Evaluate the SOC behavioral detection pipeline using controlled, synthetic adversarial telemetry and measure local detection processing time.

## Environment
- Local isolated Ubuntu development VM.
- Existing eBPF behavioral detection engine.
- Three controlled synthetic telemetry scenarios.
- No external systems or production hosts targeted.

## Test Results

| Scenario | Result |
|---|---|
| Fileless execution (memfd_create followed by memory-backed execution) | Detected |
| Process memory injection (process_vm_writev) | Detected |
| Privilege escalation (setresuid requesting effective UID 0) | Detected |

- Total scenarios: 3
- Successful detections: 3
- Detection rate: 100%
- Average local detection processing time: 0.2445 ms

## SOAR Evaluation
The authenticated n8n webhook dispatcher is present in the project. However, N8N_WEBHOOK_URL and N8N_WEBHOOK_TOKEN were not configured during this evaluation.

Therefore:
- Live SOAR webhook delivery: Not tested.
- n8n playbook execution: Not tested.
- Autonomous remediation completion time: Not measured.

The measured 0.2445 ms represents local detection processing only. It must not be interpreted as end-to-end SOAR remediation latency.

## Evidence
Detailed machine-readable results are stored in:
reports/week4-task2-results.json

## Conclusion
All three controlled synthetic scenarios successfully triggered their corresponding behavioral detections. The measured average local detection processing time was 0.2445 ms. Live adversarial execution and end-to-end SOAR remediation timing remain pending configuration of the n8n webhook and an isolated remediation test environment.
