"""Consume Kafka eBPF events and emit behavioral detection alerts."""

import argparse
import json
import os

from kafka import KafkaConsumer

from ebpf_pipeline.behavioral_engine import BehavioralDetectionEngine
from ebpf_pipeline.webhook_dispatcher import dispatch_alert


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Consume normalized eBPF events and run behavioral detectors."
        )
    )
    parser.add_argument(
        "--bootstrap-servers",
        default=os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092"),
    )
    parser.add_argument(
        "--topic",
        default=os.getenv("KAFKA_TOPIC", "ebpf-events"),
    )
    parser.add_argument(
        "--group",
        default="ebpf-behavioral-consumer",
    )
    parser.add_argument(
        "--from-beginning",
        action="store_true",
        help="Read existing events from the beginning of the topic",
    )
    args = parser.parse_args()

    consumer = KafkaConsumer(
        args.topic,
        bootstrap_servers=args.bootstrap_servers,
        group_id=args.group,
        auto_offset_reset="earliest" if args.from_beginning else "latest",
        enable_auto_commit=False,
        value_deserializer=lambda value: json.loads(value.decode("utf-8")),
    )

    engine = BehavioralDetectionEngine()
    webhook_url = os.getenv("N8N_WEBHOOK_URL", "").strip()
    webhook_token = os.getenv("N8N_WEBHOOK_TOKEN", "").strip()
    events_processed = 0
    alerts_generated = 0

    print(
        f"Behavioral detection consumer listening on {args.topic} "
        f"at {args.bootstrap_servers} (group: {args.group})",
        flush=True,
    )

    try:
        for message in consumer:
            event = message.value

            try:
                alerts = engine.observe(event)

                for alert in alerts:
                    print(
                        json.dumps(alert, indent=2, ensure_ascii=False),
                        flush=True,
                    )

                    if webhook_url:
                        delivered = dispatch_alert(
                           alert,
                           webhook_url,
                           webhook_token=webhook_token,
                        )

                        if delivered:
                            print(
                                f"n8n webhook delivered: "
                                f"{alert.get('alert_id', 'unknown')}",
                                flush=True,
                            )
                        else:
                            print(
                                f"WARNING: n8n webhook delivery failed for "
                                f"{alert.get('alert_id', 'unknown')}. "
                                "Detection will continue.",
                                flush=True,
                            )

                events_processed += 1
                alerts_generated += len(alerts)

                # Commit only after the event has been processed.
                consumer.commit()

            except (TypeError, ValueError, KeyError) as error:
                print(
                    f"Event processing error at offset {message.offset}: "
                    f"{error}",
                    flush=True,
                )
                # Do not commit this event; it can be inspected or retried.
                raise

    except KeyboardInterrupt:
        print("\nBehavioral consumer stopped.", flush=True)

    finally:
        consumer.close()

    print(
        "\n===== BEHAVIORAL DETECTION SUMMARY =====\n"
        f"Events processed: {events_processed}\n"
        f"Alerts generated: {alerts_generated}",
        flush=True,
    )


if __name__ == "__main__":
    main()
