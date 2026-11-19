# Week 1 - Task 2: Kafka eBPF Telemetry Streaming Pipeline

## Objective
Build a Kafka-based streaming architecture to ingest, normalize, and distribute eBPF telemetry events for threat hunting.

## Architecture
Tetragon/eBPF -> JSON Lines -> Python Normalizer -> Kafka Producer -> Kafka Broker -> ebpf-events Topic -> Kafka Consumer -> Security Analytics

## Infrastructure
- Apache Kafka: 4.4.0
- Deployment: KRaft, single broker
- Broker: 192.168.56.10:9092
- Topic: ebpf-events
- Partitions: 3
- Replication factor: 1
- Java: 21
- Storage: Dedicated ext4 virtual disk

## Normalized Event Schema
schema_version, event_id, timestamp, source, event_type, host, process, network, file, raw.

The original event is retained in the raw field.

## Producer Features
- JSON Lines input from file or stdin.
- Asynchronous Kafka publishing.
- Configurable flush intervals.
- Gzip compression.
- 64 KiB batches.
- Process-based partition keys.
- Kafka acknowledgements and retries.

## Consumer
Reads normalized events from the ebpf-events topic using a Kafka consumer group.

## Installation
Activate the Python virtual environment, install requirements.txt and pytest, then set PYTHONPATH=src.

## Publish Sample Events
python -m ebpf_pipeline.producer --file samples/sample-events.jsonl --bootstrap-servers 192.168.56.10:9092 --topic ebpf-events

## Consume Events
python -m ebpf_pipeline.consumer --bootstrap-servers 192.168.56.10:9092 --topic ebpf-events --from-beginning

## Live Tetragon Integration
The scripts/stream-tetragon.sh adapter expects newline-delimited JSON from tetra getevents -o json. Live Tetragon integration has not yet been validated because the tetra command is not installed on the Kali host.

## Validation Results
- Four normalizer unit tests passed.
- Kali-to-Ubuntu connectivity on port 9092 verified.
- Kafka topic creation verified.
- Three sample events successfully published.
- Three sample events successfully consumed during initial validation.
- Optimized producer successfully published another three events.
- Consumer subsequently displayed retained messages from earlier tests.

Sample events are synthetic validation data.

## Limitations
- Single Kafka broker; no broker redundancy.
- Replication factor is 1.
- No measured throughput benchmark yet.
- No TLS or SASL authentication.
- No schema registry.
- Live Tetragon integration remains to be validated.
- Downstream detection consumers remain future work.
