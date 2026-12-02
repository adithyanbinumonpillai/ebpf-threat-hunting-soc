from ebpf_pipeline.detection_utils import get_correlation_timestamp
from ebpf_pipeline.normalizer import normalize_event


def test_generated_timestamp_is_rejected_for_correlation():
    event = normalize_event({"event_type": "network"})

    assert event["timestamp_source"] == "generated"
    assert get_correlation_timestamp(event) is None


def test_real_event_timestamp_is_accepted_for_correlation():
    event = normalize_event({
        "time": "2026-11-29T10:00:00Z",
        "event_type": "network",
    })

    assert get_correlation_timestamp(event) == (
        "2026-11-29T10:00:00+00:00"
    )


def test_process_start_time_is_accepted_as_fallback():
    event = normalize_event({
        "process": {
            "pid": 1234,
            "start_time": "2026-11-29T10:00:00Z",
        },
    })

    assert get_correlation_timestamp(event) == (
        "2026-11-29T10:00:00+00:00"
    )


def test_explicit_generated_marker_is_rejected():
    event = {
        "timestamp": "2026-11-29T10:00:00Z",
        "timestamp_generated": True,
    }

    assert get_correlation_timestamp(event) is None


def test_unmarked_timestamp_remains_compatible():
    event = {"timestamp": "2026-11-29T10:00:00Z"}

    assert get_correlation_timestamp(event) == event["timestamp"]
