import pytest

from ebpf_pipeline.privilege_escalation_detection import (
    PrivilegeEscalationDetector,
)


def uid_event(syscall, args, caller_uid=1000, result=0):
    return {
        "event_id": f"event-{syscall}",
        "timestamp": "2026-11-29T10:00:00Z",
        "host": "ubuntu-ebpf",
        "event_type": "process_kprobe",
        "process": {
            "pid": 1500,
            "uid": caller_uid,
            "binary": "/tmp/suspicious",
        },
        "raw": {
            "process_kprobe": {
                "function_name": f"sys_{syscall}",
                "args": args,
                "return": result,
            }
        },
    }


def test_detects_successful_setuid_root_transition():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("setuid", [0]))

    assert alert is not None
    assert alert["detection_id"] == "EBPF-PRIV-001"
    assert alert["severity"] == "medium"
    assert alert["evidence"]["caller_uid"] == 1000
    assert alert["evidence"]["requested_effective_uid"] == 0
    assert alert["mitre"] is None


def test_detects_setreuid_effective_uid_root():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("setreuid", [-1, 0]))

    assert alert is not None
    assert alert["evidence"]["syscall"] == "setreuid"


def test_detects_setresuid_effective_uid_root():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("setresuid", [-1, 0, -1]))

    assert alert is not None
    assert alert["evidence"]["syscall"] == "setresuid"


def test_ignores_non_root_uid_change():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("setuid", [1001]))

    assert alert is None


def test_ignores_failed_uid_transition():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("setuid", [0], result=-1))

    assert alert is None


def test_ignores_root_caller():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("setuid", [0], caller_uid=0))

    assert alert is None


def test_ignores_missing_caller_uid():
    detector = PrivilegeEscalationDetector()
    event = uid_event("setuid", [0])
    del event["process"]["uid"]

    assert detector.observe(event) is None


def test_ignores_unrelated_syscall():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("execve", ["/bin/sh"]))

    assert alert is None


def test_rejects_invalid_input():
    detector = PrivilegeEscalationDetector()

    with pytest.raises(TypeError):
        detector.observe("invalid event")


def test_alert_does_not_claim_confirmed_credential_transition():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("setuid", [0]))

    assert alert is not None
    assert alert["severity"] == "medium"
    assert alert["evidence"]["credential_transition_confirmed"] is False
    assert alert["evidence"]["post_operation_euid"] is None
    assert alert["evidence"]["post_operation_credentials_available"] is False


def test_ignores_unchanged_effective_uid_in_setreuid():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("setreuid", [0, -1]))

    assert alert is None


def test_ignores_unchanged_effective_uid_in_setresuid():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("setresuid", [0, -1, 0]))

    assert alert is None


def test_ignores_malformed_syscall_arguments():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("setuid", []))

    assert alert is None


def test_alert_contains_process_context():
    detector = PrivilegeEscalationDetector()

    alert = detector.observe(uid_event("setuid", [0]))

    assert alert["evidence"]["process_pid"] == 1500
    assert alert["evidence"]["process_binary"] == "/tmp/suspicious"
    assert alert["evidence"]["event_id"] == "event-setuid"
