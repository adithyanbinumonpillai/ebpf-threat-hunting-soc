import pytest

from ebpf_pipeline.fileless_detection import FilelessMalwareDetector


def memfd_event(host="ubuntu-ebpf", pid=1234, result=3):
    return {
        "event_id": "memfd-001",
        "timestamp": "2026-11-29T10:00:00Z",
        "host": host,
        "event_type": "process_kprobe",
        "process": {"pid": pid, "uid": 1000, "binary": "/usr/bin/python3"},
        "raw": {
            "process_kprobe": {
                "function_name": "sys_memfd_create",
                "args": ["payload", 1],
                "return": result,
            }
        },
    }


def execution_event(host="ubuntu-ebpf", pid=1234, binary="/memfd:payload (deleted)"):
    return {
        "event_id": "exec-001",
        "timestamp": "2026-11-29T10:00:02Z",
        "host": host,
        "event_type": "process_exec",
        "process": {
            "pid": pid,
            "uid": 1000,
            "binary": binary,
        },
    }


def test_detects_correlated_memfd_execution():
    detector = FilelessMalwareDetector()

    assert detector.observe(memfd_event()) is None

    alert = detector.observe(execution_event())

    assert alert is not None
    assert alert["detection_id"] == "EBPF-FILELESS-001"
    assert alert["severity"] == "high"
    assert alert["evidence"]["memfd_creation_observed"] is True
    assert alert["evidence"]["execution_binary"].startswith("/memfd:")


def test_detects_memfd_execution_without_creation_event():
    detector = FilelessMalwareDetector()

    alert = detector.observe(execution_event())

    assert alert is not None
    assert alert["severity"] == "medium"
    assert alert["evidence"]["memfd_creation_observed"] is False


def test_ignores_normal_executable():
    detector = FilelessMalwareDetector()

    alert = detector.observe(
        execution_event(binary="/usr/bin/python3")
    )

    assert alert is None


def test_failed_memfd_creation_does_not_correlate():
    detector = FilelessMalwareDetector()

    detector.observe(memfd_event(result=-1))

    alert = detector.observe(execution_event())

    assert alert["severity"] == "medium"
    assert alert["evidence"]["memfd_creation_observed"] is False


def test_does_not_correlate_different_hosts():
    detector = FilelessMalwareDetector()

    detector.observe(memfd_event(host="host-one"))

    alert = detector.observe(execution_event(host="host-two"))

    assert alert["severity"] == "medium"
    assert alert["evidence"]["memfd_creation_observed"] is False


def test_rejects_invalid_input():
    detector = FilelessMalwareDetector()

    with pytest.raises(TypeError):
        detector.observe("invalid event")


def test_expired_memfd_creation_does_not_correlate():
    detector = FilelessMalwareDetector()

    detector.observe(memfd_event())

    execution = execution_event()
    execution["timestamp"] = "2026-11-29T10:02:00Z"

    alert = detector.observe(execution)

    assert alert is not None
    assert alert["severity"] == "medium"
    assert alert["evidence"]["memfd_creation_observed"] is False


def test_does_not_correlate_different_process_start_times():
    detector = FilelessMalwareDetector()

    creation = memfd_event()
    creation["process"]["start_time"] = "2026-11-29T09:59:00Z"
    detector.observe(creation)

    execution = execution_event()
    execution["process"]["start_time"] = "2026-11-29T10:00:01Z"

    alert = detector.observe(execution)

    assert alert is not None
    assert alert["severity"] == "medium"
    assert alert["evidence"]["memfd_creation_observed"] is False


def test_does_not_correlate_invalid_timestamps():
    detector = FilelessMalwareDetector()

    creation = memfd_event()
    creation["timestamp"] = "invalid"
    detector.observe(creation)

    execution = execution_event()
    execution["timestamp"] = "invalid"

    alert = detector.observe(execution)

    assert alert is not None
    assert alert["evidence"]["memfd_creation_observed"] is False


def test_correlated_creation_evidence_is_consumed():
    detector = FilelessMalwareDetector()

    detector.observe(memfd_event())

    first_alert = detector.observe(execution_event())
    second_execution = execution_event()
    second_execution["event_id"] = "exec-002"

    second_alert = detector.observe(second_execution)

    assert first_alert["evidence"]["memfd_creation_observed"] is True
    assert second_alert["evidence"]["memfd_creation_observed"] is False


def test_invalid_correlation_window_is_rejected():
    with pytest.raises(ValueError):
        FilelessMalwareDetector(correlation_window_seconds=0)


def test_invalid_execution_timestamp_does_not_consume_pending_creation():
    detector = FilelessMalwareDetector()

    detector.observe(memfd_event())

    invalid_execution = execution_event()
    invalid_execution["timestamp"] = "invalid"

    invalid_alert = detector.observe(invalid_execution)

    assert invalid_alert is not None
    assert invalid_alert["evidence"]["memfd_creation_observed"] is False

    valid_execution = execution_event()
    valid_execution["event_id"] = "exec-after-invalid"
    valid_execution["timestamp"] = "2026-11-29T10:00:03Z"

    valid_alert = detector.observe(valid_execution)

    assert valid_alert is not None
    assert valid_alert["evidence"]["memfd_creation_observed"] is True
    assert valid_alert["evidence"]["memfd_creation_event_id"] == "memfd-001"


def test_correlates_live_tetragon_memfd_fd_execution():
    detector = FilelessMalwareDetector()

    creation = {
        "event_id": "tetragon-memfd-create-9630",
        "timestamp": "2026-11-29T20:22:08.342754756Z",
        "host": "wazuh-server",
        "event_type": "process_kprobe",
        "process": {
            "pid": 9630,
            "uid": 1000,
            "binary": "/usr/bin/python3",
            "start_time": "2026-11-29T20:22:08.225859446Z",
            "exec_id": "bWFya2VyLWV4ZWMtaWQ=",
        },
        "raw": {
            "process_kprobe": {
                "process": {
                    "exec_id": "bWFya2VyLWV4ZWMtaWQ=",
                },
                "function_name": "__x64_sys_memfd_create",
                "args": [
                    {"string_arg": "ebpf-validation-exec"},
                    {"int_arg": 0},
                ],
                "return": {"int_arg": 3},
            }
        },
    }

    execution = {
        "event_id": "tetragon-memfd-exec-9630",
        "timestamp": "2026-11-29T20:22:08.608052907Z",
        "host": "wazuh-server",
        "event_type": "process_exec",
        "process": {
            "pid": 9630,
            "uid": 1000,
            "binary": "/dev/fd/3",
            "arguments": "TETRAGON_MEMFD_EXEC_CONFIRMED",
            "start_time": "2026-11-29T20:22:08.608054705Z",
        },
        "raw": {
            "process_exec": {
                "process": {
                    "pid": 9630,
                    "binary": "/dev/fd/3",
                    "start_time": "2026-11-29T20:22:08.608054705Z",
                },
                "parent": {
                    "exec_id": "bWFya2VyLWV4ZWMtaWQ=",
                },
            }
        },
    }

    assert detector.observe(creation) is None

    alert = detector.observe(execution)

    assert alert is not None
    assert alert["severity"] == "high"
    assert alert["evidence"]["memfd_creation_observed"] is True
    assert alert["evidence"]["execution_fd"] == 3
    assert alert["evidence"]["memfd_created_fd"] == 3
    assert alert["evidence"]["memfd_creation_event_id"] == (
        "tetragon-memfd-create-9630"
    )


def test_does_not_alert_on_unmatched_dev_fd_execution():
    detector = FilelessMalwareDetector()

    alert = detector.observe(
        execution_event(binary="/dev/fd/3")
    )

    assert alert is None


def test_does_not_correlate_execution_with_wrong_fd():
    detector = FilelessMalwareDetector()

    detector.observe(memfd_event(result=3))

    alert = detector.observe(
        execution_event(binary="/dev/fd/4")
    )

    assert alert is None


def test_generated_timestamps_do_not_correlate_memfd_execution():
    detector = FilelessMalwareDetector()

    creation = memfd_event()
    creation["timestamp_source"] = "generated"

    detector.observe(creation)

    execution = execution_event()
    execution["timestamp_source"] = "generated"

    alert = detector.observe(execution)

    # The legacy /memfd: path can independently produce a medium alert,
    # but generated timestamps must never establish event correlation.
    assert alert is not None
    assert alert["severity"] == "medium"
    assert alert["evidence"]["memfd_creation_observed"] is False
    assert alert["evidence"]["memfd_creation_event_id"] is None
    assert detector.pending_memfd == {}


def test_does_not_correlate_mismatched_exec_ids():
    detector = FilelessMalwareDetector()

    creation = memfd_event()
    creation["raw"]["process_kprobe"]["process"] = {
        "exec_id": "creation-exec-id"
    }

    execution = execution_event(binary="/dev/fd/3")
    execution["raw"] = {
        "process_exec": {
            "parent": {
                "exec_id": "different-exec-id"
            }
        }
    }

    detector.observe(creation)
    alert = detector.observe(execution)

    assert alert is None
    assert detector.pending_memfd
    assert 3 in next(iter(detector.pending_memfd.values()))


def test_does_not_correlate_when_execution_parent_exec_id_is_missing():
    detector = FilelessMalwareDetector()

    creation = memfd_event()
    creation["raw"]["process_kprobe"]["process"] = {
        "exec_id": "creation-exec-id"
    }

    execution = execution_event(binary="/dev/fd/3")

    detector.observe(creation)
    alert = detector.observe(execution)

    assert alert is None
    assert detector.pending_memfd
    assert 3 in next(iter(detector.pending_memfd.values()))
