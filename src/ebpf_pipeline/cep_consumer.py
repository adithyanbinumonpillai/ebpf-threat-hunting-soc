"""Consume normalized Kafka events and build process execution trees."""

import argparse
import json
import os

from kafka import KafkaConsumer

from ebpf_pipeline.cep import ProcessTreeCorrelator


def main():
    parser = argparse.ArgumentParser(
        description="Correlate Kafka eBPF events into process trees."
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
        default="ebpf-cep-consumer",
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
        value_deserializer=lambda value: json.loads(
            value.decode("utf-8")
        ),
    )

    correlator = ProcessTreeCorrelator()

    print(
        f"CEP consumer listening on {args.topic} "
        f"at {args.bootstrap_servers}"
    )
    print("Press Ctrl+C to display the correlated process trees.")

    try:
        for message in consumer:
            added = correlator.add_event(message.value)

            if added:
                print(
                    f"Correlated event: {message.value.get('event_type', 'unknown')} "
                    f"| processes: {correlator.process_count()}",
                    flush=True,
                )

    except KeyboardInterrupt:
        print("\nCEP consumer stopped.")

    finally:
        consumer.close()

    print("\n===== PROCESS EXECUTION TREES =====")
    print(json.dumps(correlator.build_forest(), indent=2))


if __name__ == "__main__":
    main()
