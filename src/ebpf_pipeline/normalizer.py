import hashlib
import json
import socket
from datetime import datetime, timezone
from typing import Any


def _parse_timestamp(value):
    """Convert supported timestamp values to an aware UTC ISO string."""
    if isinstance(value, (int, float)):
        # Handle Unix timestamps in seconds or milliseconds.
        if value > 10_000_000_000:
            value /= 1000

        try:
            return datetime.fromtimestamp(
                value, tz=timezone.utc
            ).isoformat()
        except (ValueError, OSError, OverflowError):
            return None

    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)

            return parsed.astimezone(timezone.utc).isoformat()
        except ValueError:
            return None

    return None


def _get_timestamp_details(event, process):
    """Return a normalized timestamp and the field it came from."""
    candidates = (
        ("event.time", event.get("time")),
        ("event.timestamp", event.get("timestamp")),
        ("process.start_time", process.get("start_time")),
    )

    for source, value in candidates:
        timestamp = _parse_timestamp(value)
        if timestamp is not None:
            return timestamp, source

    return datetime.now(timezone.utc).isoformat(), "generated"


def _event_type(event: dict) -> str:
    """Classify common Tetragon event structures."""
    if event.get("event_type"):
        return str(event["event_type"]).lower()

    if "process_exec" in event or "process_exec" in event.get("type", ""):
        return "process_exec"

    if "process_exit" in event or "process_exit" in event.get("type", ""):
        return "process_exit"

    if "process_kprobe" in event or "process_kprobe" in event.get("type", ""):
        return "process_kprobe"

    if "process" in event:
        return "process"

    if "network" in event or "sock" in event:
        return "network"

    if "file" in event:
        return "file"

    return "unknown"



def _get_ptrace_probe(event: dict[str, Any]):
    probe = event.get("process_kprobe")
    if not isinstance(probe, dict):
        raw = event.get("raw", {})
        probe = raw.get("process_kprobe", {}) if isinstance(raw, dict) else {}
    return probe if isinstance(probe, dict) else {}


def _extract_ptrace_request(event: dict[str, Any]):
    probe = _get_ptrace_probe(event)
    if probe.get("function_name") not in ("sys_ptrace", "__x64_sys_ptrace"):
        return None
    args = probe.get("args", [])
    if not isinstance(args, list) or not args:
        return None
    value = args[0]
    if isinstance(value, dict):
        value = value.get("int_arg", value.get("value"))
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _extract_ptrace_return(event: dict[str, Any]):
    probe = _get_ptrace_probe(event)
    if probe.get("function_name") not in ("sys_ptrace", "__x64_sys_ptrace"):
        return None
    value = probe.get("return")
    if isinstance(value, dict):
        value = value.get("int_arg", value.get("value"))
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def normalize_event(event: dict[str, Any]) -> dict[str, Any]:
    """Convert a raw eBPF/Tetragon event into a consistent envelope."""
    if not isinstance(event, dict):
        raise TypeError("Input event must be a JSON object")

    raw = json.dumps(event, sort_keys=True, default=str)
    event_id = hashlib.sha256(raw.encode("utf-8")).hexdigest()

    process = event.get("process")
    if not isinstance(process, dict) or not process:
        process = {}
        for container_name in ("process_kprobe", "process_exec", "process_exit"):
            container = event.get(container_name)
            if (
                isinstance(container, dict)
                and isinstance(container.get("process"), dict)
            ):
                process = container["process"]
                break

    timestamp, timestamp_source = _get_timestamp_details(event, process)

    return {
        "schema_version": "1.0",
        "event_id": event_id,
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "source": "tetragon",
        "event_type": _event_type(event),
        "host": event.get("node_name") or event.get("hostname") or socket.gethostname(),
        "process": {
            "pid": process.get("pid"),
            "uid": process.get("uid"),
            "start_time": process.get("start_time"),
            "binary": process.get("binary"),
            "arguments": process.get("arguments"),
            "cwd": process.get("cwd"),
            "parent": process.get("parent"),
        },
        "network": event.get("network") or event.get("sock") or {},
        "file": event.get("file") or {},
        "ptrace_request": _extract_ptrace_request(event),
        "ptrace_return": _extract_ptrace_return(event),
        "raw": event,
    }
