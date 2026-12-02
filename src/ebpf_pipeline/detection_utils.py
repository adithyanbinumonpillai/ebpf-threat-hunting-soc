"""Shared utilities for behavioral anomaly detection."""

import hashlib
import json


def get_raw_event(event):
    """Return the original event payload when available."""
    raw = event.get("raw")
    return raw if isinstance(raw, dict) else event


def get_process(event):
    """Extract normalized process metadata."""
    process = event.get("process", {})
    return process if isinstance(process, dict) else {}


def get_kprobe(event):
    """Find a kprobe payload in common event layouts."""
    raw = get_raw_event(event)

    for container in (raw, event):
        for key in ("process_kprobe", "syscall"):
            payload = container.get(key)
            if isinstance(payload, dict):
                return payload

    return {}


def _unwrap_tetragon_value(value):
    """Unwrap single-variant Tetragon argument/return objects."""
    while isinstance(value, dict) and len(value) == 1:
        key, nested = next(iter(value.items()))

        # Tetragon KprobeArgument variants.
        if key.endswith("_arg"):
            value = nested
        else:
            break

    return value


def extract_syscall_name(event):
    """Extract and normalize a syscall or kernel function name."""
    payload = get_kprobe(event)

    name = (
        payload.get("syscall_name")
        or payload.get("function_name")
        or payload.get("name")
    )

    if not isinstance(name, str):
        return None

    name = name.strip().lower()

    # Tetragon may expose architecture-specific syscall wrapper names.
    prefixes = (
        "__x64_sys_",
        "__arm64_sys_",
        "__ia32_sys_",
        "__se_sys_",
        "__do_sys_",
        "sys_",
    )

    for prefix in prefixes:
        if name.startswith(prefix):
            name = name[len(prefix):]
            break

    return name or None


def extract_syscall_args(event):
    """Extract syscall arguments and unwrap Tetragon typed values."""
    payload = get_kprobe(event)
    args = payload.get("args", payload.get("arguments", []))

    if isinstance(args, (list, tuple)):
        return [_unwrap_tetragon_value(arg) for arg in args]

    if isinstance(args, dict):
        return {
            key: _unwrap_tetragon_value(value)
            for key, value in args.items()
        }

    return []


def extract_syscall_return(event):
    """Extract and unwrap the syscall return value."""
    payload = get_kprobe(event)
    result = payload.get("return", payload.get("return_value"))

    return _unwrap_tetragon_value(result)


def build_alert(
    event,
    detection_id,
    detection_name,
    severity,
    confidence,
    risk_score,
    description,
    evidence,
    mitre=None,
):
    """Build a consistent, structured behavioral detection alert."""
    process = get_process(event)

    timestamp = event.get("timestamp")
    host = event.get("host") or event.get("node_name")

    alert = {
        "schema_version": "1.0",
        "alert_id": None,
        "alert_type": "behavioral_anomaly",
        "detection_id": detection_id,
        "detection_name": detection_name,
        "severity": severity,
        "confidence": round(float(confidence), 2),
        "risk_score": int(risk_score),
        "timestamp": timestamp,
        "host": host,
        "process": {
            "pid": process.get("pid"),
            "uid": process.get("uid"),
            "binary": process.get("binary"),
        },
        "description": description,
        "evidence": evidence,
        "mitre": mitre,
    }

    # Stable identifier: repeated processing of the same evidence
    # produces the same alert ID.
    identity = {
        "detection_id": detection_id,
        "event_id": event.get("event_id"),
        "timestamp": timestamp,
        "host": host,
        "process": alert["process"],
        "evidence": evidence,
    }

    canonical = json.dumps(identity, sort_keys=True, default=str)
    alert["alert_id"] = hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()[:16]

    return alert


from datetime import datetime, timezone


def parse_event_timestamp(value):
    """Parse an event timestamp into an aware UTC datetime."""
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None

    if not isinstance(value, str) or not value.strip():
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def is_within_correlation_window(previous_timestamp, current_timestamp,
                                 window_seconds=60):
    """Return True only for chronological events inside the time window."""
    previous = parse_event_timestamp(previous_timestamp)
    current = parse_event_timestamp(current_timestamp)

    if previous is None or current is None:
        return False

    elapsed = (current - previous).total_seconds()

    return 0 <= elapsed <= window_seconds


def get_process_identity(event):
    """Return host, PID and process start time for correlation."""
    process = get_process(event)

    return (
        event.get("host") or event.get("node_name"),
        process.get("pid"),
        process.get("start_time"),
    )


def get_correlation_timestamp(event):
    """Return a trustworthy event timestamp for correlation, or None.

    Normalized events explicitly marked as generated must not participate
    in time-window correlation. Unmarked timestamps remain supported for
    existing direct detector inputs and test fixtures.
    """
    if event.get("timestamp_source") == "generated":
        return None

    if event.get("timestamp_generated") is True:
        return None

    timestamp = event.get("timestamp")

    return timestamp if parse_event_timestamp(timestamp) is not None else None
