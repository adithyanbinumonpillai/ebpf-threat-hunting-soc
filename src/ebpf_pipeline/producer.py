import argparse
import json
import os
import sys

from kafka import KafkaProducer
from kafka.errors import KafkaError

from ebpf_pipeline.normalizer import normalize_event


def read_events(stream):
    """Read newline-delimited JSON objects."""
    for line_number, line in enumerate(stream, start=1):
        if not line.strip():
            continue

        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Invalid JSON on line {line_number}: {exc}"
            ) from exc

        if not isinstance(event, dict):
            raise ValueError(
                f"Line {line_number} must contain a JSON object"
            )

        yield event


def partition_key(event):
    """Keep events for the same process on the same partition."""
    process = event.get("process", {})
    pid = process.get("pid") if isinstance(process, dict) else None

    if pid is not None:
        return f'{event["host"]}:{pid}'

    return event["event_id"]


def main():
    parser = argparse.ArgumentParser(
        description="Normalize eBPF JSON events and publish them to Kafka."
    )
    parser.add_argument("--file", help="Input JSONL file; defaults to stdin")
    parser.add_argument(
        "--bootstrap-servers",
        default=os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092"),
    )
    parser.add_argument(
        "--topic",
        default=os.getenv("KAFKA_TOPIC", "ebpf-events"),
    )
    parser.add_argument(
        "--flush-every",
        type=int,
        default=1000,
        help="Flush after this many messages",
    )
    args = parser.parse_args()

    if args.flush_every < 1:
        parser.error("--flush-every must be at least 1")

    stream = open(args.file, encoding="utf-8") if args.file else sys.stdin

    producer = KafkaProducer(
        bootstrap_servers=args.bootstrap_servers,
        value_serializer=lambda value: json.dumps(value).encode("utf-8"),
        key_serializer=lambda value: value.encode("utf-8"),
        acks="all",
        compression_type="gzip",
        batch_size=65536,
        linger_ms=10,
        buffer_memory=67108864,
        retries=5,
        max_in_flight_requests_per_connection=5,
    )

    sent = 0
    pending = []

    try:
        for raw_event in read_events(stream):
            normalized = normalize_event(raw_event)

            future = producer.send(
                args.topic,
                key=partition_key(normalized),
                value=normalized,
            )
            pending.append(future)
            sent += 1

            if len(pending) >= args.flush_every:
                producer.flush()
                for result in pending:
                    result.get(timeout=30)
                pending.clear()

        producer.flush()

        for result in pending:
            result.get(timeout=30)

        print(
            f"Successfully published {sent} event(s) "
            f"to {args.topic} at {args.bootstrap_servers}"
        )

    except (KafkaError, ValueError, OSError) as exc:
        print(f"Producer error: {exc}", file=sys.stderr)
        sys.exit(1)
    finally:
        producer.close()
        if args.file:
            stream.close()


if __name__ == "__main__":
    main()
