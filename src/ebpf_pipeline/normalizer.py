import hashlib
import json
import socket
from datetime import datetime, timezone
from typing import Any


def _get_timestamp(event: dict) -> str:
    """Extract an event timestamp or use the current UTC time."""
    candidates = [
        event.get("time"),
        event.get("timestamp"),
        event.get("process", {}).get("start_time")
        if isinstance(event.get("process"), dict) else None,
    ]

    for value in candidates:
        if value is None:
            continue

        if isinstance(value, (int, float)):
            # Handle Unix timestamps in seconds or milliseconds.
            if value > 10_000_000_000:
                value /= 1000
            try:
                return datetime.fromtimestamp(
                    value, tz=timezone.utc
                ).isoformat()
            except (ValueError, OSError, OverflowError):
                continue

        if isinstance(value, str):
            try:
                parsed = datetime.fromisoformat(
                    value.replace("Z", "+00:00")
                )
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.astimezone(timezone.utc).isoformat()
            except ValueError:
                continue

    return datetime.now(timezone.utc).isoformat()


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


def normalize_event(event: dict[str, Any]) -> dict[str, Any]:
    """Convert a raw eBPF/Tetragon event into a consistent envelope."""
    if not isinstance(event, dict):
        raise TypeError("Input event must be a JSON object")

    raw = json.dumps(event, sort_keys=True, default=str)
    event_id = hashlib.sha256(raw.encode("utf-8")).hexdigest()

    process = event.get("process", {})
    if not isinstance(process, dict):
        process = {}

    return {
        "schema_version": "1.0",
        "event_id": event_id,
        "timestamp": _get_timestamp(event),
        "source": "tetragon",
        "event_type": _event_type(event),
        "host": event.get("node_name") or event.get("hostname") or socket.gethostname(),
        "process": {
            "pid": process.get("pid"),
            "uid": process.get("uid"),
            "binary": process.get("binary"),
            "arguments": process.get("arguments"),
            "cwd": process.get("cwd"),
            "parent": process.get("parent"),
        },
        "network": event.get("network") or event.get("sock") or {},
        "file": event.get("file") or {},
        "raw": event,
    }
