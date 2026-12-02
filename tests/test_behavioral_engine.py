import pytest

from ebpf_pipeline.behavioral_engine import BehavioralDetectionEngine


def event(syscall, args, result=0, timestamp="2026-11-29T10:00:00Z"):
    return {
        "event_id": f"event-{syscall}",
        "timestamp": timestamp,
        "host": "ubuntu-ebpf",
        "event_type": "process_kprobe",
        "process": {
            "pid": 1500,
            "uid": 1000,
            "start_time": "2026-11-29T09:59:00Z",
            "binary": "/tmp/test-process",
        },
        "raw": {
            "process_kprobe": {
                "function_name": f"sys_{syscall}",
                "args": args,
                "return": result,
            }
        },
    }


def test_engine_ignores_unrelated_event():
    engine = BehavioralDetectionEngine()

    alerts = engine.observe({
        "event_id": "normal-001",
        "timestamp": "2026-11-29T10:00:00Z",
        "host": "ubuntu-ebpf",
        "event_type": "process_exec",
        "process": {
            "pid": 2000,
            "uid": 1000,
            "binary": "/usr/bin/curl",
        },
        "raw": {},
    })

    assert alerts == []


def test_engine_detects_privilege_transition_request():
    engine = BehavioralDetectionEngine()

    alerts = engine.observe(event("setuid", [0]))

    assert len(alerts) == 1
    assert alerts[0]["detection_id"] == "EBPF-PRIV-001"


def test_engine_correlates_memory_injection_across_events():
    engine = BehavioralDetectionEngine()

    attach = event("ptrace", [16, 2500])
    write = event(
        "process_vm_writev",
        [2500, [], 1, [], 1, 0],
        result=128,
        timestamp="2026-11-29T10:00:10Z",
    )

    assert engine.observe(attach) == []

    alerts = engine.observe(write)

    assert len(alerts) == 1
    assert alerts[0]["detection_id"] == "EBPF-MEMORY-001"
    assert alerts[0]["severity"] == "critical"


def test_engine_correlates_fileless_execution_across_events():
    engine = BehavioralDetectionEngine()

    creation = event("memfd_create", ["payload", 1])
    creation["raw"]["process_kprobe"]["return"] = 7

    execution = {
        "event_id": "memfd-exec-001",
        "timestamp": "2026-11-29T10:00:05Z",
        "host": "ubuntu-ebpf",
        "event_type": "process_exec",
        "process": {
            "pid": 1500,
            "uid": 1000,
            "start_time": "2026-11-29T09:59:00Z",
            "binary": "/memfd:payload",
        },
        "raw": {},
    }

    assert engine.observe(creation) == []

    alerts = engine.observe(execution)

    assert len(alerts) == 1
    assert alerts[0]["detection_id"] == "EBPF-FILELESS-001"
    assert alerts[0]["severity"] == "high"


def test_engine_returns_empty_list_for_failed_operations():
    engine = BehavioralDetectionEngine()

    alerts = engine.observe(event("setuid", [0], result=-1))

    assert alerts == []


def test_engine_rejects_non_dictionary_event():
    engine = BehavioralDetectionEngine()

    with pytest.raises(TypeError):
        engine.observe("invalid event")
