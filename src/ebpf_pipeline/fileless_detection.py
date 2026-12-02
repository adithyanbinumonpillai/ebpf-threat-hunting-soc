"""Behavioral detection for suspicious memory-backed execution."""

import re

from ebpf_pipeline.detection_utils import (
    build_alert,
    extract_syscall_name,
    extract_syscall_return,
    get_correlation_timestamp,
    get_process,
    get_process_identity,
    is_within_correlation_window,
    parse_event_timestamp,
)


class FilelessMalwareDetector:
    """Correlate memfd creation with subsequent memory-backed execution."""

    DETECTION_ID = "EBPF-FILELESS-001"
    CORRELATION_WINDOW_SECONDS = 60

    def __init__(self, correlation_window_seconds=None):
        self.correlation_window_seconds = (
            correlation_window_seconds
            if correlation_window_seconds is not None
            else self.CORRELATION_WINDOW_SECONDS
        )

        if self.correlation_window_seconds <= 0:
            raise ValueError("correlation_window_seconds must be positive")

        self.pending_memfd = {}

    @staticmethod
    def _process_key(event):
        host, pid, start_time = get_process_identity(event)

        if host is None or pid is None:
            return None

        return host, pid, start_time

    @staticmethod
    def _is_memfd_execution(binary):
        if not isinstance(binary, str):
            return False

        path = binary.lower()

        return (
            path.startswith("/memfd:")
            or path.startswith("memfd:")
            or "/memfd:" in path
        )

    @staticmethod
    def _extract_fd_execution(binary):
        """Extract an FD from a Linux descriptor-based executable path."""
        if not isinstance(binary, str):
            return None

        match = re.fullmatch(
            r"/(?:dev/fd|proc/(?:self|[0-9]+)/fd)/([0-9]+)",
            binary.strip(),
            flags=re.IGNORECASE,
        )

        return int(match.group(1)) if match else None

    @staticmethod
    def _extract_exec_id(event, process_role):
        """Extract a Tetragon process exec_id from the original event."""
        raw = event.get("raw")
        if not isinstance(raw, dict):
            return None

        if process_role == "creation":
            container = raw.get("process_kprobe")
            identity = (
                container.get("process")
                if isinstance(container, dict)
                else None
            )
        elif process_role == "execution_parent":
            container = raw.get("process_exec")
            identity = (
                container.get("parent")
                if isinstance(container, dict)
                else None
            )
        else:
            return None

        if not isinstance(identity, dict):
            return None

        exec_id = identity.get("exec_id")
        return exec_id if isinstance(exec_id, str) and exec_id else None

    def _expire_old_entries(self, current_timestamp):
        """Remove expired evidence without accepting invalid timestamps."""
        if parse_event_timestamp(current_timestamp) is None:
            return

        for process_key, descriptors in list(self.pending_memfd.items()):
            for fd, evidence in list(descriptors.items()):
                if not is_within_correlation_window(
                    evidence["timestamp"],
                    current_timestamp,
                    self.correlation_window_seconds,
                ):
                    descriptors.pop(fd, None)

            if not descriptors:
                self.pending_memfd.pop(process_key, None)

    def observe(self, event):
        """Process one event and return an alert or None."""
        if not isinstance(event, dict):
            raise TypeError("event must be a dictionary")

        timestamp = get_correlation_timestamp(event)
        self._expire_old_entries(timestamp)

        process = get_process(event)
        process_key = self._process_key(event)
        syscall = extract_syscall_name(event)

        if syscall == "memfd_create":
            result = extract_syscall_return(event)

            try:
                fd = int(result)
                successful = fd >= 0
            except (TypeError, ValueError):
                fd = None
                successful = False

            if (
                successful
                and process_key is not None
                and parse_event_timestamp(timestamp) is not None
            ):
                self.pending_memfd.setdefault(process_key, {})[fd] = {
                    "event_id": event.get("event_id"),
                    "timestamp": timestamp,
                    "fd": fd,
                    "exec_id": self._extract_exec_id(event, "creation"),
                    "host": event.get("host"),
                    "pid": process.get("pid"),
                    "process_start_time": process_key[2],
                }

            return None

        if event.get("event_type") != "process_exec":
            return None

        binary = process.get("binary")
        execution_fd = self._extract_fd_execution(binary)
        memfd_path = self._is_memfd_execution(binary)

        # A descriptor path alone does not prove that the descriptor is a
        # memfd. Require a matching successful memfd_create return value.
        if execution_fd is None and not memfd_path:
            return None

        previous = None
        previous_key = None
        current_timestamp = parse_event_timestamp(timestamp)

        if process_key is not None and current_timestamp is not None:
            descriptors = self.pending_memfd.get(process_key, {})

            if execution_fd is not None:
                candidate = descriptors.get(execution_fd)
                execution_parent_exec_id = self._extract_exec_id(
                    event, "execution_parent"
                )

                if candidate is not None:
                    creation_exec_id = candidate.get("exec_id")

                    if creation_exec_id is None and execution_parent_exec_id is None:
                        lineage_matches = True
                    else:
                        lineage_matches = (
                            creation_exec_id is not None
                            and execution_parent_exec_id is not None
                            and creation_exec_id == execution_parent_exec_id
                        )

                    if (
                        lineage_matches
                        and is_within_correlation_window(
                            candidate["timestamp"],
                            timestamp,
                            self.correlation_window_seconds,
                        )
                    ):
                        previous = descriptors.pop(execution_fd)
                        previous_key = process_key

                # Tetragon may report a new start_time after execve.
                # Use the explicit exec_id relationship in that case.
                if previous is None and execution_parent_exec_id is not None:
                    for owner_key, owner_descriptors in list(
                        self.pending_memfd.items()
                    ):
                        candidate = owner_descriptors.get(execution_fd)

                        if candidate is None:
                            continue

                        if (
                            candidate.get("exec_id") == execution_parent_exec_id
                            and candidate.get("host") == event.get("host")
                            and candidate.get("pid") == process.get("pid")
                            and is_within_correlation_window(
                                candidate["timestamp"],
                                timestamp,
                                self.correlation_window_seconds,
                            )
                        ):
                            previous = owner_descriptors.pop(execution_fd)
                            previous_key = owner_key
                            break

            elif memfd_path and descriptors:
                # Legacy /memfd:name paths do not expose an FD.
                fd, candidate = max(
                    descriptors.items(),
                    key=lambda item: parse_event_timestamp(
                        item[1]["timestamp"]
                    ),
                )

                if is_within_correlation_window(
                    candidate["timestamp"],
                    timestamp,
                    self.correlation_window_seconds,
                ):
                    previous = descriptors.pop(fd)
                    previous_key = process_key

            if previous_key is not None:
                owner_descriptors = self.pending_memfd.get(previous_key, {})
                if not owner_descriptors:
                    self.pending_memfd.pop(previous_key, None)

            if not descriptors:
                self.pending_memfd.pop(process_key, None)

        correlated = previous is not None

        # /dev/fd/N is not inherently a memfd. Do not alert unless the
        # exact descriptor matches a successful memfd_create event.
        if execution_fd is not None and not correlated:
            return None

        evidence = {
            "execution_binary": binary,
            "execution_fd": execution_fd,
            "memory_backed_execution": True,
            "memfd_creation_observed": correlated,
            "memfd_created_fd": previous["fd"] if correlated else None,
            "memfd_creation_event_id": (
                previous["event_id"] if correlated else None
            ),
            "execution_event_id": event.get("event_id"),
            "correlation_key": {
                "host": process_key[0] if process_key else None,
                "pid": process_key[1] if process_key else None,
                "process_start_time": (
                    process_key[2] if process_key else None
                ),
                "process_lifetime_identity_complete": (
                    process_key is not None and process_key[2] is not None
                ),
            },
            "correlation_window_seconds": self.correlation_window_seconds,
        }

        return build_alert(
            event=event,
            detection_id=self.DETECTION_ID,
            detection_name="Suspicious Memory-Backed Execution",
            severity="high" if correlated else "medium",
            confidence=0.95 if correlated else 0.80,
            risk_score=90 if correlated else 70,
            description=(
                "A process executed the exact file descriptor returned "
                "by a successful memfd_create operation within the "
                "correlation window."
                if correlated
                else
                "A process executed from a memory-backed memfd path, "
                "but matching creation evidence was unavailable."
            ),
            evidence=evidence,
            # memfd execution alone does not establish Reflective Code Loading.
            mitre=None,
        )


def detect_fileless(event):
    """Convenience function for detecting a single event."""
    return FilelessMalwareDetector().observe(event)
