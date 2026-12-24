"""Behavioral detection for suspicious cross-process memory manipulation."""

from ebpf_pipeline.detection_utils import (
    build_alert,
    extract_syscall_args,
    extract_syscall_name,
    extract_syscall_return,
    get_correlation_timestamp,
    get_process,
    get_process_identity,
    is_within_correlation_window,
    parse_event_timestamp,
)


class MemoryInjectionDetector:
    """Correlate ptrace attachment and successful memory writes."""

    DETECTION_ID = "EBPF-MEMORY-001"
    CORRELATION_WINDOW_SECONDS = 60

    PTRACE_POKETEXT = 4
    PTRACE_POKEDATA = 5
    PTRACE_ATTACH = 16
    PTRACE_SEIZE = 0x4206

    def __init__(self, correlation_window_seconds=None):
        self.correlation_window_seconds = (
            correlation_window_seconds
            if correlation_window_seconds is not None
            else self.CORRELATION_WINDOW_SECONDS
        )

        if self.correlation_window_seconds <= 0:
            raise ValueError("correlation_window_seconds must be positive")

        self.attachments = {}

    @staticmethod
    def _source_key(event):
        host, pid, start_time = get_process_identity(event)

        if host is None or pid is None:
            return None

        return host, pid, start_time

    @staticmethod
    def _successful(result, require_positive=False):
        try:
            value = int(result)
        except (TypeError, ValueError):
            return False

        return value > 0 if require_positive else value == 0

    @staticmethod
    def _target_pid(args, index):
        try:
            if isinstance(args, dict):
                value = args.get(str(index), args.get(index))
            else:
                value = args[index]

            target = int(value)
            return target if target > 0 else None
        except (IndexError, KeyError, TypeError, ValueError):
            return None

    def _expire_old_entries(self, current_timestamp):
        if parse_event_timestamp(current_timestamp) is None:
            return

        expired = []

        for key, evidence in self.attachments.items():
            if not is_within_correlation_window(
                evidence["timestamp"],
                current_timestamp,
                self.correlation_window_seconds,
            ):
                expired.append(key)

        for key in expired:
            self.attachments.pop(key, None)

    @staticmethod
    def _ptrace_mapping():
        return {
            "framework": "MITRE ATT&CK",
            "tactic": {
                "id": "TA0005",
                "name": "Defense Evasion",
            },
            "technique": {
                "id": "T1055.008",
                "name": "Ptrace System Calls",
            },
            "assessment": "behavioral_indicator",
        }

    def observe(self, event):
        """Process one event and return an alert when evidence supports it."""
        if not isinstance(event, dict):
            raise TypeError("event must be a dictionary")

        timestamp = get_correlation_timestamp(event)
        self._expire_old_entries(timestamp)

        syscall = extract_syscall_name(event)

        if syscall not in ("ptrace", "process_vm_writev"):
            return None

        source = self._source_key(event)

        if source is None:
            return None

        args = extract_syscall_args(event)
        result = extract_syscall_return(event)

        if syscall == "ptrace":
            request = self._target_pid(args, 0)
            target_pid = self._target_pid(args, 1)

            if target_pid is None:
                return None

            if request in (self.PTRACE_ATTACH, self.PTRACE_SEIZE):
                if (
                    self._successful(result)
                    and parse_event_timestamp(timestamp) is not None
                ):
                    self.attachments[(source, target_pid)] = {
                        "request": request,
                        "event_id": event.get("event_id"),
                        "timestamp": timestamp,
                    }

                return None

            if request in (
                self.PTRACE_POKETEXT,
                self.PTRACE_POKEDATA,
            ):
                if not self._successful(result):
                    return None

                evidence = {
                    "syscall": "ptrace",
                    "request": request,
                    "target_pid": target_pid,
                    "return_value": result,
                    "memory_write_observed": True,
                    "ptrace_attachment_observed": False,
                }

                return self._create_alert(
                    event,
                    source,
                    target_pid,
                    "ptrace_memory_write",
                    evidence,
                    correlated=False,
                    mitre=self._ptrace_mapping(),
                )

            return None

        # process_vm_writev: args[0] is the target PID.
        target_pid = self._target_pid(args, 0)

        if target_pid is None or not self._successful(
            result, require_positive=True
        ):
            return None

        attachment_key = (source, target_pid)
        attachment = None
        current_timestamp = parse_event_timestamp(timestamp)

        if current_timestamp is not None:
            candidate = self.attachments.get(attachment_key)

            if candidate is not None and is_within_correlation_window(
                candidate["timestamp"],
                timestamp,
                self.correlation_window_seconds,
            ):
                attachment = self.attachments.pop(attachment_key, None)

        correlated = attachment is not None

        evidence = {
            "syscall": "process_vm_writev",
            "target_pid": target_pid,
            "return_value": result,
            "bytes_written": int(result),
            "ptrace_attachment_observed": correlated,
            "ptrace_event_id": (
                attachment["event_id"] if correlated else None
            ),
        }

        return self._create_alert(
            event,
            source,
            target_pid,
            "process_vm_writev",
            evidence,
            correlated=correlated,
            # process_vm_writev is not a ptrace syscall.
            mitre=None,
        )

    def _create_alert(
        self,
        event,
        source,
        target_pid,
        operation,
        evidence,
        correlated,
        mitre=None,
    ):
        evidence["source_pid"] = source[1]
        evidence["host"] = source[0]
        evidence["source_process_start_time"] = source[2]
        evidence["process_lifetime_identity_complete"] = source[2] is not None
        evidence["operation"] = operation
        evidence["correlation_window_seconds"] = (
            self.correlation_window_seconds
        )

        return build_alert(
            event=event,
            detection_id=self.DETECTION_ID,
            detection_name="Suspicious Cross-Process Memory Manipulation",
            severity="critical" if correlated else "high",
            confidence=0.98 if correlated else 0.85,
            risk_score=98 if correlated else 85,
            description=(
                "A process successfully attached to a target process "
                "and subsequently performed a cross-process memory write "
                "within the correlation window."
                if correlated
                else
                "A process successfully performed a cross-process "
                "memory-writing operation. Validate the source process "
                "and target process context."
            ),
            evidence=evidence,
            mitre=mitre,
        )
