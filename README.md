# ebpf-threat-hunting-soc
 eBPF-Powered Autonomous Threat Hunting SOC - Zaalima Development Project 3
## Team Members
- Member 1: Fidal@1
- Member 2: Adithyan@2
- Member 3: Shihad@3
- Member 4: Ananthu@4

## Week 1 - Task 2: Kafka Telemetry Streaming

Implemented a Python-based eBPF telemetry ingestion and normalization pipeline using Apache Kafka.

### Features
- Normalizes Tetragon-style JSON events into a consistent event schema.
- Publishes normalized events to the Kafka `ebpf-events` topic.
- Uses asynchronous producer publishing, batching, and gzip compression.
- Uses process-based partition keys.
- Includes a Kafka consumer and normalizer unit tests.
- Includes a Tetragon streaming adapter.

### Validation
- Four normalizer unit tests passed.
- Three synthetic events successfully published and consumed.
- Kali-to-Ubuntu Kafka connectivity verified.
- GitHub Actions validation workflow added.

See [Week 1 Task 2 documentation](docs/week1-task2.md) for architecture, setup, execution, and validation details.
