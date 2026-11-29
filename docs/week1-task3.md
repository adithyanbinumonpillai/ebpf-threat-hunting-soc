# Week 1 – Task 3: Syscall-to-MITRE ATT&CK Mapping

## Objective
Design a schema that translates raw kernel syscall and process execution events into structured MITRE ATT&CK candidate mappings.

## 1. Event Schema
The mapper adds these fields:
- mitre_schema_version: Mapping schema version.
- syscall: Extracted syscall name, arguments, and return value.
- mapping_status: Candidate or unmapped.
- mitre: Framework, tactic, technique, confidence, assessment, and evidence.

## 2. MITRE ATT&CK Mapping Rules

| Event or syscall | Tactic | Technique |
|---|---|---|
| bash, sh, dash execution | Execution (TA0002) | Unix Shell (T1059.004) |
| python, python3 execution | Execution (TA0002) | Python (T1059.006) |
| ptrace syscall | Defense Evasion (TA0005) | Ptrace System Calls (T1055.008) |

## 3. Mapping Assessment
- candidate: A supported mapping rule matched.
- unmapped: No supported rule matched.
- Confidence: low.
- Assessment: requires_context.
- Evidence records the matched process binary or syscall name.

A candidate mapping does not prove malicious activity. Additional telemetry and investigation are required.

## 4. Example Ptrace Event

Input:
```json
{
  "event_type": "process_kprobe",
  "raw": {
    "process_kprobe": {
      "function_name": "sys_ptrace",
      "args": [16, 1234],
      "return": 0
    }
  }
}
