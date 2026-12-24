"""Behavioral detection for suspicious root-UID transition requests."""

from ebpf_pipeline.detection_utils import (
    build_alert,
    extract_syscall_args,
    extract_syscall_name,
    extract_syscall_return,
    get_process,
)


class PrivilegeEscalationDetector:
    """Detect successful non-root requests to set the effective UID to root."""

    DETECTION_ID = "EBPF-PRIV-001"
    UNCHANGED_UID = -1

    @staticmethod
    def _as_int(value):
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _argument(args, index):
        try:
            if isinstance(args, dict):
                value = args.get(str(index), args.get(index))
            else:
                value = args[index]

            return int(value)
        except (IndexError, KeyError, TypeError, ValueError):
            return None

    @staticmethod
    def _successful(result):
        try:
            return int(result) == 0
        except (TypeError, ValueError):
            return False

    def _effective_uid_target(self, syscall, args):
        if syscall == "setuid":
            return self._argument(args, 0)

        if syscall in ("setreuid", "setresuid"):
            return self._argument(args, 1)

        return None

    def observe(self, event):
        """Inspect a syscall event and return a structured alert or None."""
        if not isinstance(event, dict):
            raise TypeError("event must be a dictionary")

        syscall = extract_syscall_name(event)

        if syscall not in ("setuid", "setreuid", "setresuid"):
            return None

        process = get_process(event)
        caller_uid = self._as_int(process.get("uid"))

        # Caller identity is required to assess a non-root request.
        if caller_uid is None or caller_uid == 0:
            return None

        args = extract_syscall_args(event)
        requested_euid = self._effective_uid_target(syscall, args)
        result = extract_syscall_return(event)

        # -1 means leave the effective UID unchanged for setreuid/setresuid.
        if requested_euid != 0 or not self._successful(result):
            return None

        evidence = {
            "syscall": syscall,
            "caller_uid": caller_uid,
            "requested_effective_uid": requested_euid,
            "syscall_return": result,
            "successful_uid_transition_requested": True,
            "credential_transition_confirmed": False,
            "post_operation_euid": None,
            "post_operation_credentials_available": False,
            "process_pid": process.get("pid"),
            "process_binary": process.get("binary"),
            "event_id": event.get("event_id"),
        }

        return build_alert(
            event=event,
            detection_id=self.DETECTION_ID,
            detection_name="Suspicious Root UID Transition Request",
            severity="medium",
            confidence=0.75,
            risk_score=65,
            description=(
                "A process identified with a non-root UID successfully "
                "requested an effective UID of root. The resulting "
                "credentials have not been independently confirmed. "
                "Validate post-operation credentials, user namespace "
                "context, executable identity, and process ancestry."
            ),
            evidence=evidence,
            # A UID transition request alone does not justify a specific
            # MITRE ATT&CK technique.
            mitre=None,
        )


def detect_privilege_escalation(event):
    """Convenience function for processing a single event."""
    return PrivilegeEscalationDetector().observe(event)
