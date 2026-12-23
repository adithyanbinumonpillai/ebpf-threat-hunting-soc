import json
import os
import tempfile
from collections import deque
from pathlib import Path

from kafka import KafkaConsumer

from ebpf_pipeline.behavioral_engine import BehavioralDetectionEngine
from ebpf_pipeline.mitre_mapper import map_to_mitre

BOOTSTRAP_SERVERS = "192.168.56.10:9092"
TOPIC = "ebpf-events"
GROUP_ID = "grafana-live-feed-v2"
OUTPUT = Path("/tmp/grafana-feed/events.json")
MAX_EVENTS = 200

events = deque(maxlen=MAX_EVENTS)
engine = BehavioralDetectionEngine()


def write_feed():
    document = {
        "data_mode": "LIVE_TETRAGON_KAFKA_WITH_DETECTIONS",
        "generated_for": "Live Tetragon telemetry and behavioral detection alerts",
        "event_count": len(events),
        "alert_count": sum(1 for event in events if event.get("alert_count", 0) > 0),
        "events": list(events),
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    fd, temporary_path = tempfile.mkstemp(
        dir=OUTPUT.parent,
        prefix="grafana-events-",
        suffix=".tmp",
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(document, file, indent=2)
            file.flush()
            os.fsync(file.fileno())

        os.replace(temporary_path, OUTPUT)

    finally:
        if os.path.exists(temporary_path):
            os.unlink(temporary_path)


consumer = KafkaConsumer(
    TOPIC,
    bootstrap_servers=BOOTSTRAP_SERVERS,
    group_id=GROUP_ID,
    auto_offset_reset="earliest",
    enable_auto_commit=True,
    value_deserializer=lambda value: json.loads(value.decode("utf-8")),
)

print(f"Reading {TOPIC} from {BOOTSTRAP_SERVERS}", flush=True)
print(f"Writing live feed to {OUTPUT}", flush=True)
print(f"Consumer group: {GROUP_ID}", flush=True)
print("Behavioral detectors: fileless, memory injection, privilege escalation", flush=True)
print(f"Retaining up to {MAX_EVENTS} events", flush=True)

try:
    for message in consumer:
        event = map_to_mitre(message.value)

        # Run all stateful behavioral detectors against this event.
        alerts = engine.observe(event)

        # Keep all genuine alerts associated with their triggering event.
        event["alerts"] = alerts
        event["alert_count"] = len(alerts)
        event["record_type"] = "BEHAVIORAL_ALERT" if alerts else "RAW_TELEMETRY"
        event["event_count"] = 1

        # Populate dashboard fields only when a detector actually alerts.
        if alerts:
            primary_alert = alerts[0]
            event["alert_id"] = primary_alert.get("alert_id")
            event["detection_id"] = primary_alert.get("detection_id")
            event["detection_name"] = primary_alert.get("detection_name")
            event["severity"] = primary_alert.get("severity")
            event["confidence"] = primary_alert.get("confidence")
            event["risk_score"] = primary_alert.get("risk_score")
            event["description"] = primary_alert.get("description")
        else:
            event["alert_id"] = None
            event["detection_id"] = None
            event["detection_name"] = None
            event["severity"] = None
            event["confidence"] = None
            event["risk_score"] = None
            event["description"] = None

        events.append(event)
        write_feed()

        for alert in alerts:
            print(
                f"BEHAVIORAL ALERT: "
                f"id={alert.get('detection_id')} "
                f"severity={alert.get('severity')} "
                f"confidence={alert.get('confidence')} "
                f"risk={alert.get('risk_score')} "
                f"pid={alert.get('process', {}).get('pid')}",
                flush=True,
            )

        print(
            f"Grafana feed updated: "
            f"type={event.get('event_type')} "
            f"record={event.get('record_type')} "
            f"pid={event.get('process', {}).get('pid')} "
            f"MITRE={event.get('mitre', {}).get('technique', {}).get('id') if event.get('mitre') else 'unmapped'} "
            f"alerts={len(alerts)} "
            f"feed_size={len(events)}",
            flush=True,
        )

except KeyboardInterrupt:
    print("\nGrafana bridge stopped.", flush=True)

finally:
    consumer.close()
