from ebpf_pipeline.detection_utils import (
    get_process,
    get_kprobe,
    extract_syscall_name,
    extract_syscall_args,
    extract_syscall_return,
    build_alert,
)


def test_extracts_process_metadata():
    event = {
        "process": {
            "pid": 1234,
            "uid": 1000,
            "binary": "/usr/bin/python3",
        }
    }

    assert get_process(event)["pid"] == 1234


def test_extracts_ptrace_from_tetragon_event():
    event = {
        "raw": {
            "process_kprobe": {
                "function_name": "sys_ptrace",
                "args": [16, 1234],
                "return": 0,
            }
        }
    }

    assert extract_syscall_name(event) == "ptrace"
    assert extract_syscall_args(event) == [16, 1234]
    assert extract_syscall_return(event) == 0


def test_extracts_syscall_from_normalized_event():
    event = {
        "event_type": "process_kprobe",
        "syscall": {
            "name": "process_vm_writev",
            "args": [100, 200],
            "return_value": 8,
        },
    }

    assert extract_syscall_name(event) == "process_vm_writev"
    assert extract_syscall_args(event) == [100, 200]
    assert extract_syscall_return(event) == 8


def test_unknown_syscall_returns_none():
    assert extract_syscall_name({"event_type": "network"}) is None


def test_builds_structured_alert():
    event = {
        "event_id": "event-001",
        "timestamp": "2026-11-29T10:00:00Z",
        "host": "ubuntu-ebpf",
        "process": {
            "pid": 1234,
            "uid": 1000,
            "binary": "/usr/bin/python3",
        },
    }

    alert = build_alert(
        event=event,
        detection_id="TEST-001",
        detection_name="Test Detection",
        severity="high",
        confidence=0.9,
        risk_score=85,
        description="Test alert",
        evidence={"indicator": "test"},
        mitre=None,
    )

    assert alert["alert_type"] == "behavioral_anomaly"
    assert alert["severity"] == "high"
    assert alert["confidence"] == 0.9
    assert alert["process"]["pid"] == 1234
    assert alert["alert_id"]


def test_alert_id_is_deterministic():
    event = {
        "event_id": "event-002",
        "process": {"pid": 2000},
    }

    kwargs = {
        "event": event,
        "detection_id": "TEST-002",
        "detection_name": "Test",
        "severity": "medium",
        "confidence": 0.7,
        "risk_score": 60,
        "description": "Test",
        "evidence": {"indicator": "repeat"},
    }

    assert build_alert(**kwargs)["alert_id"] == build_alert(**kwargs)["alert_id"]


def test_extracts_architecture_specific_tetragon_syscall():
    event = {
        "raw": {
            "process_kprobe": {
                "function_name": "__x64_sys_ptrace",
                "args": [
                    {"int_arg": 16},
                    {"int_arg": 2345},
                    {"int_arg": 0},
                    {"int_arg": 0},
                ],
                "return": {"int_arg": 0},
            }
        }
    }

    assert extract_syscall_name(event) == "ptrace"
    assert extract_syscall_args(event) == [16, 2345, 0, 0]
    assert extract_syscall_return(event) == 0


def test_extracts_arm64_syscall_name():
    event = {
        "process_kprobe": {
            "function_name": "__arm64_sys_setuid",
            "args": [{"int_arg": 0}],
            "return": {"int_arg": 0},
        }
    }

    assert extract_syscall_name(event) == "setuid"
    assert extract_syscall_args(event) == [0]
    assert extract_syscall_return(event) == 0


def test_preserves_multi_field_argument_objects():
    event = {
        "process_kprobe": {
            "function_name": "sys_example",
            "args": [
                {"int_arg": 123},
                {"file_arg": {"path": "/tmp/example"}},
                {"first": 1, "second": 2},
            ],
        }
    }

    assert extract_syscall_args(event) == [
        123,
        {"path": "/tmp/example"},
        {"first": 1, "second": 2},
    ]
