import pytest

from ebpf_pipeline.memory_injection_detection import MemoryInjectionDetector


def ptrace_event(request, target_pid=2000, source_pid=1000, result=0,
                 host="ubuntu-ebpf"):
    return {
        "event_id": f"ptrace-{request}",
        "timestamp": "2026-11-29T10:00:00Z",
        "host": host,
        "event_type": "process_kprobe",
        "process": {
            "pid": source_pid,
            "uid": 1000,
            "binary": "/usr/bin/python3",
        },
        "raw": {
            "process_kprobe": {
                "function_name": "sys_ptrace",
                "args": [request, target_pid, 0, 0],
                "return": result,
            }
        },
    }


def process_vm_write_event(target_pid=2000, source_pid=1000,
                           result=128, host="ubuntu-ebpf"):
    return {
        "event_id": "vm-write-001",
        "timestamp": "2026-11-29T10:00:02Z",
        "host": host,
        "event_type": "process_kprobe",
        "process": {
            "pid": source_pid,
            "uid": 1000,
            "binary": "/usr/bin/python3",
        },
        "raw": {
            "process_kprobe": {
                "function_name": "sys_process_vm_writev",
                "args": [target_pid, 1, 0, 1, 0, 0],
                "return": result,
            }
        },
    }


def test_correlates_ptrace_attach_and_memory_write():
    detector = MemoryInjectionDetector()

    assert detector.observe(ptrace_event(16)) is None

    alert = detector.observe(process_vm_write_event())

    assert alert is not None
    assert alert["detection_id"] == "EBPF-MEMORY-001"
    assert alert["severity"] == "critical"
    assert alert["evidence"]["ptrace_attachment_observed"] is True
    assert alert["evidence"]["source_pid"] == 1000
    assert alert["evidence"]["target_pid"] == 2000
    assert alert["evidence"]["bytes_written"] == 128


def test_detects_ptrace_pokedata():
    detector = MemoryInjectionDetector()

    alert = detector.observe(ptrace_event(5))

    assert alert is not None
    assert alert["severity"] == "high"
    assert alert["evidence"]["memory_write_observed"] is True


def test_detects_ptrace_poketext():
    detector = MemoryInjectionDetector()

    alert = detector.observe(ptrace_event(4))

    assert alert is not None
    assert alert["evidence"]["operation"] == "ptrace_memory_write"


def test_attachment_alone_does_not_alert():
    detector = MemoryInjectionDetector()

    alert = detector.observe(ptrace_event(16))

    assert alert is None


def test_failed_ptrace_attachment_is_not_correlated():
    detector = MemoryInjectionDetector()

    detector.observe(ptrace_event(16, result=-1))
    alert = detector.observe(process_vm_write_event())

    assert alert is not None
    assert alert["severity"] == "high"
    assert alert["evidence"]["ptrace_attachment_observed"] is False


def test_zero_byte_memory_write_does_not_alert():
    detector = MemoryInjectionDetector()

    alert = detector.observe(process_vm_write_event(result=0))

    assert alert is None


def test_does_not_correlate_different_hosts():
    detector = MemoryInjectionDetector()

    detector.observe(ptrace_event(16, host="host-one"))
    alert = detector.observe(process_vm_write_event(host="host-two"))

    assert alert is not None
    assert alert["severity"] == "high"
    assert alert["evidence"]["ptrace_attachment_observed"] is False


def test_rejects_invalid_input():
    detector = MemoryInjectionDetector()

    with pytest.raises(TypeError):
        detector.observe("invalid event")


def test_expired_attachment_does_not_correlate():
    detector = MemoryInjectionDetector()

    detector.observe(ptrace_event(16))

    write = process_vm_write_event()
    write["timestamp"] = "2026-11-29T10:02:00Z"

    alert = detector.observe(write)

    assert alert is not None
    assert alert["severity"] == "high"
    assert alert["evidence"]["ptrace_attachment_observed"] is False
    assert alert["mitre"] is None


def test_does_not_correlate_different_process_start_times():
    detector = MemoryInjectionDetector()

    attachment = ptrace_event(16)
    attachment["process"]["start_time"] = "2026-11-29T09:59:00Z"
    detector.observe(attachment)

    write = process_vm_write_event()
    write["process"]["start_time"] = "2026-11-29T10:00:01Z"

    alert = detector.observe(write)

    assert alert is not None
    assert alert["evidence"]["ptrace_attachment_observed"] is False


def test_invalid_timestamp_does_not_create_attachment():
    detector = MemoryInjectionDetector()

    attachment = ptrace_event(16)
    attachment["timestamp"] = "invalid"
    detector.observe(attachment)

    alert = detector.observe(process_vm_write_event())

    assert alert is not None
    assert alert["evidence"]["ptrace_attachment_observed"] is False


def test_process_vm_writev_does_not_claim_ptrace_technique():
    detector = MemoryInjectionDetector()

    alert = detector.observe(process_vm_write_event())

    assert alert is not None
    assert alert["mitre"] is None


def test_correlated_process_vm_writev_does_not_claim_ptrace_technique():
    detector = MemoryInjectionDetector()

    detector.observe(ptrace_event(16))
    alert = detector.observe(process_vm_write_event())

    assert alert is not None
    assert alert["severity"] == "critical"
    assert alert["evidence"]["ptrace_attachment_observed"] is True
    assert alert["mitre"] is None


def test_direct_ptrace_memory_write_has_ptrace_mapping():
    detector = MemoryInjectionDetector()

    alert = detector.observe(ptrace_event(5))

    assert alert is not None
    assert alert["mitre"]["technique"]["id"] == "T1055.008"


def test_invalid_correlation_window_is_rejected():
    with pytest.raises(ValueError):
        MemoryInjectionDetector(correlation_window_seconds=0)


def test_invalid_write_timestamp_does_not_consume_pending_attachment():
    detector = MemoryInjectionDetector()

    detector.observe(ptrace_event(16))

    invalid_write = process_vm_write_event()
    invalid_write["timestamp"] = "invalid"

    invalid_alert = detector.observe(invalid_write)

    assert invalid_alert is not None
    assert invalid_alert["severity"] == "high"
    assert invalid_alert["evidence"]["ptrace_attachment_observed"] is False

    valid_write = process_vm_write_event()
    valid_write["event_id"] = "vm-write-after-invalid"
    valid_write["timestamp"] = "2026-11-29T10:00:03Z"

    valid_alert = detector.observe(valid_write)

    assert valid_alert is not None
    assert valid_alert["severity"] == "critical"
    assert valid_alert["evidence"]["ptrace_attachment_observed"] is True
    assert valid_alert["evidence"]["ptrace_event_id"] == "ptrace-16"


def test_generated_timestamps_do_not_correlate_memory_write():
    detector = MemoryInjectionDetector()

    attachment = ptrace_event(16)
    attachment["timestamp_source"] = "generated"

    detector.observe(attachment)

    write = process_vm_write_event()
    write["timestamp_source"] = "generated"

    alert = detector.observe(write)

    assert alert is not None
    assert alert["severity"] == "high"
    assert alert["evidence"]["ptrace_attachment_observed"] is False
    assert detector.attachments == {}
