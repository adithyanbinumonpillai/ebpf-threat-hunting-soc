from ebpf_pipeline.normalizer import normalize_event
from ebpf_pipeline.behavioral_engine import BehavioralDetectionEngine


HOST = "ubuntu-ebpf"
PROCESS_START = "2026-11-29T09:59:00Z"


def kprobe_event(function_name, args, result, timestamp, pid=4000,
                 uid=1000, binary="/usr/bin/python3", host=HOST):
    """Build a Tetragon-style process_kprobe event."""
    return {
        "time": timestamp,
        "node_name": host,
        "process_kprobe": {
            "process": {
                "pid": pid,
                "uid": uid,
                "binary": binary,
                "start_time": PROCESS_START,
            },
            "function_name": function_name,
            "args": args,
            "return": result,
        },
    }


def test_detects_fileless_execution_from_normalized_tetragon_events():
    engine = BehavioralDetectionEngine()

    creation = kprobe_event(
        "__x64_sys_memfd_create",
        [{"string_arg": "payload"}, {"int_arg": 1}],
        {"int_arg": 3},
        "2026-11-29T10:00:00Z",
    )

    execution = {
        "time": "2026-11-29T10:00:02Z",
        "node_name": HOST,
        "process_exec": {
            "process": {
                "pid": 4000,
                "uid": 1000,
                "binary": "/memfd:payload (deleted)",
                "start_time": PROCESS_START,
            }
        },
    }

    assert engine.observe(normalize_event(creation)) == []

    alerts = engine.observe(normalize_event(execution))

    assert len(alerts) == 1
    assert alerts[0]["detection_id"] == "EBPF-FILELESS-001"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["evidence"]["memfd_creation_observed"] is True


def test_detects_correlated_memory_injection_from_tetragon_events():
    engine = BehavioralDetectionEngine()

    attach = kprobe_event(
        "__x64_sys_ptrace",
        [
            {"int_arg": 16},
            {"int_arg": 5000},
            {"int_arg": 0},
            {"int_arg": 0},
        ],
        {"int_arg": 0},
        "2026-11-29T10:00:00Z",
    )

    memory_write = kprobe_event(
        "__x64_sys_process_vm_writev",
        [
            {"int_arg": 5000},
            {"int_arg": 0},
            {"int_arg": 1},
            {"int_arg": 0},
            {"int_arg": 1},
            {"int_arg": 0},
        ],
        {"int_arg": 64},
        "2026-11-29T10:00:03Z",
    )

    assert engine.observe(normalize_event(attach)) == []

    alerts = engine.observe(normalize_event(memory_write))

    assert len(alerts) == 1
    assert alerts[0]["detection_id"] == "EBPF-MEMORY-001"
    assert alerts[0]["severity"] == "critical"
    assert alerts[0]["evidence"]["ptrace_attachment_observed"] is True
    assert alerts[0]["evidence"]["target_pid"] == 5000


def test_detects_successful_root_uid_request_from_tetragon_event():
    engine = BehavioralDetectionEngine()

    event = kprobe_event(
        "__x64_sys_setuid",
        [{"int_arg": 0}],
        {"int_arg": 0},
        "2026-11-29T10:00:00Z",
        pid=6000,
        uid=1000,
        binary="/usr/bin/example",
    )

    alerts = engine.observe(normalize_event(event))

    assert len(alerts) == 1
    assert alerts[0]["detection_id"] == "EBPF-PRIV-001"
    assert alerts[0]["severity"] == "medium"
    assert alerts[0]["evidence"]["credential_transition_confirmed"] is False


def test_ignores_failed_root_uid_request_from_tetragon_event():
    engine = BehavioralDetectionEngine()

    event = kprobe_event(
        "__x64_sys_setuid",
        [{"int_arg": 0}],
        {"int_arg": -1},
        "2026-11-29T10:00:00Z",
        pid=6000,
        uid=1000,
    )

    assert engine.observe(normalize_event(event)) == []


def test_does_not_correlate_memory_events_across_hosts():
    engine = BehavioralDetectionEngine()

    attach = kprobe_event(
        "__x64_sys_ptrace",
        [{"int_arg": 16}, {"int_arg": 5000}],
        {"int_arg": 0},
        "2026-11-29T10:00:00Z",
        host="host-a",
    )

    memory_write = kprobe_event(
        "__x64_sys_process_vm_writev",
        [{"int_arg": 5000}],
        {"int_arg": 64},
        "2026-11-29T10:00:03Z",
        host="host-b",
    )

    assert engine.observe(normalize_event(attach)) == []

    alerts = engine.observe(normalize_event(memory_write))

    # The write is suspicious, but the attachment belongs to another host.
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["evidence"]["ptrace_attachment_observed"] is False
