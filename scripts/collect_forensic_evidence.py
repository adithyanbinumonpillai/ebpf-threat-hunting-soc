#!/usr/bin/env python3
"""Collect JSONL security events and generate a forensic timeline."""

import argparse
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


REMOTE_ACCESS_PORTS = {22, 135, 139, 445, 3389, 5985, 5986}


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_events(paths):
    events = []
    manifest = []

    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(f"Evidence file not found: {path}")

        manifest.append({
            "file": str(path),
            "sha256": sha256_file(path),
        })

        with path.open(encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, 1):
                if not line.strip():
                    continue

                try:
                    event = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"Invalid JSON in {path}, line {line_number}: {exc}"
                    ) from exc

                if not isinstance(event, dict):
                    raise ValueError(
                        f"Expected JSON object in {path}, line {line_number}"
                    )

                event["_evidence_file"] = str(path)
                event["_line_number"] = line_number
                events.append(event)

    return events, manifest


def build_timeline(events):
    timeline = []

    for event in events:
        process = event.get("process") or {}
        network = event.get("network") or {}
        file_info = event.get("file") or {}

        timestamp = event.get("timestamp") or ""
        try:
            parsed_time = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )
            if parsed_time.tzinfo is None:
                parsed_time = parsed_time.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            parsed_time = datetime.max.replace(tzinfo=timezone.utc)

        port = network.get("port")
        try:
            port = int(port) if port is not None else None
        except (TypeError, ValueError):
            port = None

        candidate = (
            event.get("event_type") == "network"
            and port in REMOTE_ACCESS_PORTS
        )

        if candidate:
            classification = "potential_lateral_movement"
            description = (
                f"Network connection to {network.get('destination', 'unknown')} "
                f"on remote-access port {port}"
            )
        elif event.get("event_type") == "process_exec":
            classification = "process_execution"
            description = f"Process executed: {process.get('binary', 'unknown')}"
        elif event.get("event_type") == "network":
            classification = "network_activity"
            description = (
                f"{network.get('protocol', 'unknown')} connection to "
                f"{network.get('destination', 'unknown')}:{port or 'unknown'}"
            )
        elif event.get("event_type") == "file":
            classification = "file_activity"
            description = (
                f"{file_info.get('operation', 'activity')} "
                f"{file_info.get('path', 'unknown')}"
            )
        else:
            classification = "other_activity"
            description = f"Event type: {event.get('event_type', 'unknown')}"

        timeline.append({
            "timestamp": timestamp,
            "_sort_time": parsed_time,
            "host": event.get("host", "unknown"),
            "event_type": event.get("event_type", "unknown"),
            "pid": process.get("pid"),
            "uid": process.get("uid"),
            "process": process.get("binary"),
            "destination": network.get("destination"),
            "port": port,
            "file_path": file_info.get("path"),
            "classification": classification,
            "description": description,
            "event_id": event.get("event_id"),
            "evidence_file": event.get("_evidence_file"),
            "evidence_line": event.get("_line_number"),
        })

    timeline.sort(key=lambda item: item["_sort_time"])
    for item in timeline:
        item.pop("_sort_time")

    return timeline


def main():
    parser = argparse.ArgumentParser(
        description="Collect JSONL security evidence and generate a forensic timeline."
    )
    parser.add_argument(
        "--input", nargs="+", required=True,
        help="One or more JSONL evidence files"
    )
    parser.add_argument(
        "--output", default="reports/forensic",
        help="Output directory (default: reports/forensic)"
    )
    args = parser.parse_args()

    paths = [Path(item) for item in args.input]
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    events, manifest = load_events(paths)
    timeline = build_timeline(events)

    json_path = output_dir / "forensic-timeline.json"
    csv_path = output_dir / "forensic-timeline.csv"
    manifest_path = output_dir / "evidence-manifest.json"
    report_path = output_dir / "forensic-summary.md"

    with json_path.open("w", encoding="utf-8") as stream:
        json.dump(timeline, stream, indent=2)

    fields = [
        "timestamp", "host", "event_type", "pid", "uid", "process",
        "destination", "port", "file_path", "classification",
        "description", "event_id", "evidence_file", "evidence_line",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(timeline)

    with manifest_path.open("w", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2)

    candidates = [
        item for item in timeline
        if item["classification"] == "potential_lateral_movement"
    ]

    with report_path.open("w", encoding="utf-8") as stream:
        stream.write("# Forensic Evidence Collection Summary\n\n")
        stream.write(f"- Events collected: {len(events)}\n")
        stream.write(f"- Evidence files: {len(manifest)}\n")
        stream.write(f"- Potential lateral-movement indicators: {len(candidates)}\n\n")
        stream.write(
            "Potential indicators are heuristic leads, not proof of lateral "
            "movement. Validate them with destination-host and authentication "
            "evidence.\n\n"
        )
        stream.write("## Chronological Timeline\n\n")
        stream.write(
            "| Timestamp | Host | Event | PID | Classification | Description |\n"
        )
        stream.write("|---|---|---|---:|---|---|\n")
        for item in timeline:
            values = [
                item["timestamp"], item["host"], item["event_type"],
                item["pid"] if item["pid"] is not None else "",
                item["classification"], item["description"],
            ]
            safe = [str(value).replace("|", "\\|").replace("\n", " ") for value in values]
            stream.write("| " + " | ".join(safe) + " |\n")

    print(f"Events collected: {len(events)}")
    print(f"Potential lateral-movement indicators: {len(candidates)}")
    print(f"Timeline JSON: {json_path}")
    print(f"Timeline CSV: {csv_path}")
    print(f"Evidence manifest: {manifest_path}")
    print(f"Summary report: {report_path}")


if __name__ == "__main__":
    main()
