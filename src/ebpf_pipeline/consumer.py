import argparse
import json
import os

from kafka import KafkaConsumer
from ebpf_pipeline.mitre_mapper import map_to_mitre


def main():
    parser = argparse.ArgumentParser(
        description="Consume normalized eBPF events and map them to MITRE ATT&CK."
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
        default="ebpf-threat-hunting-consumer",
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
        enable_auto_commit=True,
        value_deserializer=lambda value: json.loads(value.decode("utf-8")),
    )

    print(
        f"Listening on {args.topic} at {args.bootstrap_servers} "
        f"(group: {args.group})"
    )

    try:
        for message in consumer:
            event = map_to_mitre(message.value)
            print(json.dumps(event, indent=2))
    except KeyboardInterrupt:
        print("\nConsumer stopped.")
    finally:
        consumer.close()


if __name__ == "__main__":
    main()
