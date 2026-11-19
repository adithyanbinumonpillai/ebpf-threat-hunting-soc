#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

export PYTHONPATH="${PROJECT_DIR}/src${PYTHONPATH:+:${PYTHONPATH}}"

BOOTSTRAP_SERVERS="${KAFKA_BOOTSTRAP_SERVERS:-192.168.56.10:9092}"
TOPIC="${KAFKA_TOPIC:-ebpf-events}"

echo "Streaming Tetragon events to ${BOOTSTRAP_SERVERS}/${TOPIC}"

sudo tetra getevents -o json |
  python -m ebpf_pipeline.producer \
    --bootstrap-servers "$BOOTSTRAP_SERVERS" \
    --topic "$TOPIC"
