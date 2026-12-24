# Week 1 - Task 1: eBPF Telemetry Deployment

## Objective

Deploy Tetragon on Linux to observe process execution,
selected sensitive-file access, and outgoing TCP connections.

## Validated environment

- Deployment: one Ubuntu server, accessed over SSH
- Ubuntu: 24.04.5 LTS
- Running kernel during tests: 6.8.0-88-generic
- Architecture: x86_64
- Kernel BTF: /sys/kernel/btf/vmlinux
- Docker: 29.1.3
- Tetragon image: quay.io/cilium/tetragon:v1.8.0

## Configuration

- Base Tetragon sensor: process execution and exit events
- policies/network-egress.yaml: filtered outgoing TCP tracing
- policies/file-monitoring.yaml: selected sensitive-file access
- scripts/start-tetragon.sh: deployment helper

The policies were downloaded from the upstream Tetragon main
branch. The local copies are the configurations tested here.
They were not retrieved from an immutable upstream commit.

## Deployment

Prerequisites:
- An authorized Linux lab host
- Docker installed and running
- Sudo access
- Readable /sys/kernel/btf/vmlinux
- Both policy files present

For a host without an existing container named tetragon:

    ./scripts/start-tetragon.sh

Verify startup:

    sudo docker ps -a --filter name=tetragon
    sudo docker logs --tail 100 tetragon

Confirm successful loading of both tracing policies.

## Validation

Start the event viewer in terminal A:

    sudo docker exec -it tetragon tetra getevents -o compact

Run tests on the same Ubuntu server in terminal B:

    /usr/bin/printf '%s\n' 'SOC_EXEC_TEST_001'
    curl -4 --connect-timeout 10 --max-time 20 -I https://ebpf.io
    sudo head -c 1 /etc/shadow > /dev/null

Observed results:
- Process event containing SOC_EXEC_TEST_001
- Curl TCP connect event with destination port 443
- Head read event for /etc/shadow

The file-read test does not modify /etc/shadow or print its contents.

## Evidence

Local evidence files:
- evidence/task1-events.txt
- evidence/environment.txt
- evidence/tetragon-startup.log

Review and sanitize logs before sharing or committing them.

## Scope and limitations

- Validated on one Linux server, not a fleet.
- This is selected tracing, not coverage of every syscall.
- The network policy does not capture all protocols or packets.
- The file policy does not monitor every file.
- No CPU-overhead benchmark has been performed.
- Automatic restart after a host reboot is not configured.
- Kafka, detection logic, MITRE mapping, and response automation
  are outside this completed validation.
- Startup reported a file-policy type-validation warning.
  Policy loading and the tested read event still succeeded.
- Startup reported gRPC TLS/client-verification warnings.
  API hardening remains to be reviewed before production use.
- A pending kernel upgrade was reported; validation applies
  to the running kernel recorded above.

## Security

Tetragon runs as a privileged container.
Use only on authorized hosts.
Do not publish its management API without appropriate controls.
