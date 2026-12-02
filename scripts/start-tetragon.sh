#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

for file in network-egress.yaml file-monitoring.yaml behavioral-syscalls.yaml; do
  if [[ ! -s "$PROJECT_ROOT/policies/$file" ]]; then
    echo "Missing or empty policy: $PROJECT_ROOT/policies/$file" >&2
    exit 1
  fi
done

if [[ ! -r /sys/kernel/btf/vmlinux ]]; then
  echo "Required BTF file is unavailable." >&2
  exit 1
fi

sudo docker info >/dev/null

if sudo docker container inspect tetragon >/dev/null 2>&1; then
  echo "Container 'tetragon' already exists."
  echo "Check it with: sudo docker ps -a --filter name=tetragon"
  echo "This script will not remove or replace it automatically."
  exit 1
fi

sudo docker run -d --name tetragon \
  --pid=host \
  --cgroupns=host \
  --privileged \
  -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf \
  -v "$PROJECT_ROOT/policies/network-egress.yaml:/etc/tetragon/tetragon.tp.d/network-egress.yaml:ro" \
  -v "$PROJECT_ROOT/policies/file-monitoring.yaml:/etc/tetragon/tetragon.tp.d/file-monitoring.yaml:ro" \
  -v "$PROJECT_ROOT/policies/behavioral-syscalls.yaml:/etc/tetragon/tetragon.tp.d/behavioral-syscalls.yaml:ro" \
  quay.io/cilium/tetragon:v1.8.0

echo "Startup requested. Verify container status and policy-loading logs."
