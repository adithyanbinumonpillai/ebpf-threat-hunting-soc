import json
import time
from pathlib import Path
from datetime import datetime, timezone

from ebpf_pipeline.behavioral_engine import BehavioralDetectionEngine

def event(syscall, args, ret, timestamp, pid=4242, binary="/usr/bin/python3"):
    return {
        "event_id": f"sim-{syscall}-{timestamp}",
        "timestamp": timestamp,
        "event_type": "process_kprobe",
        "host": "isolated-lab",
        "process": {
            "pid": pid,
            "uid": 1000,
            "binary": binary,
            "start_time": "12345"
        },
        "syscall": {
            "name": syscall,
            "args": args,
            "return": ret
        }
    }

engine = BehavioralDetectionEngine()
results = []

def run_test(name, events):
    start = time.perf_counter_ns()
    alerts = []
    for item in events:
        alerts.extend(engine.observe(item))
    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
    results.append({
        "scenario": name,
        "simulation": "synthetic controlled telemetry",
        "detected": bool(alerts),
        "alert_count": len(alerts),
        "detection_processing_ms": round(elapsed_ms, 4),
        "alerts": alerts
    })

base = time.time()

# Scenario 1: memory-backed execution after memfd creation
run_test("Fileless execution", [
    event("memfd_create", ["payload", 0], 3, base),
    {
        "event_id": "sim-fileless-exec",
        "timestamp": base + 1,
        "event_type": "process_exec",
        "host": "isolated-lab",
        "process": {
            "pid": 4242, "uid": 1000, "binary": "/memfd:payload",
            "start_time": "12345"
        }
    }
])

# Scenario 2: successful process_vm_writev
run_test("Process memory injection", [
    event("process_vm_writev", [4243, 1, 1], 64, base + 10)
])

# Scenario 3: non-root process requests effective UID 0
run_test("Privilege escalation attempt", [
    event("setresuid", [-1, 0, -1], 0, base + 20)
])

output = {
    "task": "Week 4 Task 2 - SOAR remediation response evaluation",
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "test_type": "controlled synthetic telemetry simulation",
    "environment": "local isolated development VM",
    "results": results,
    "summary": {
        "scenarios": len(results),
        "detected": sum(r["detected"] for r in results),
        "total_alerts": sum(r["alert_count"] for r in results),
        "average_detection_processing_ms": round(
            sum(r["detection_processing_ms"] for r in results) / len(results), 4
        )
    },
    "limitation": "Processing time measures local detector execution only. It does not measure live adversary execution, Kafka transport, n8n delivery, or completed remediation."
}

Path("reports").mkdir(exist_ok=True)
Path("reports/week4-task2-results.json").write_text(json.dumps(output, indent=2))
print(json.dumps(output["summary"], indent=2))
print("Detailed results: reports/week4-task2-results.json")
