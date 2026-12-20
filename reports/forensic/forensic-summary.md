# Forensic Evidence Collection Summary

- Events collected: 3
- Evidence files: 1
- Potential lateral-movement indicators: 0

Potential indicators are heuristic leads, not proof of lateral movement. Validate them with destination-host and authentication evidence.

## Chronological Timeline

| Timestamp | Host | Event | PID | Classification | Description |
|---|---|---|---:|---|---|
| 2026-11-19T10:00:00+00:00 | ubuntu-ebpf | process_exec | 1234 | process_execution | Process executed: /usr/bin/curl |
| 2026-11-19T10:00:05+00:00 | ubuntu-ebpf | network | 1234 | network_activity | TCP connection to 93.184.216.34:443 |
| 2026-11-19T10:00:10+00:00 | ubuntu-ebpf | file | 1234 | file_activity | write /tmp/downloaded-file |
