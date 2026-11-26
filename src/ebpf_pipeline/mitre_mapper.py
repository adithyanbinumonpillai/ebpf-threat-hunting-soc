from pathlib import PurePosixPath
from typing import Any


MITRE_RULES = {
    "bash": {
        "tactic": {"id": "TA0002", "name": "Execution"},
        "technique": {"id": "T1059.004", "name": "Unix Shell"},
    },
    "sh": {
        "tactic": {"id": "TA0002", "name": "Execution"},
        "technique": {"id": "T1059.004", "name": "Unix Shell"},
    },
    "dash": {
        "tactic": {"id": "TA0002", "name": "Execution"},
        "technique": {"id": "T1059.004", "name": "Unix Shell"},
    },
    "python": {
        "tactic": {"id": "TA0002", "name": "Execution"},
        "technique": {"id": "T1059.006", "name": "Python"},
    },
    "python3": {
        "tactic": {"id": "TA0002", "name": "Execution"},
        "technique": {"id": "T1059.006", "name": "Python"},
    },
}

SYSCALL_RULES = {
    "ptrace": {
        "tactic": {"id": "TA0005", "name": "Defense Evasion"},
        "technique": {
            "id": "T1055.008",
            "name": "Ptrace System Calls",
        },
    }
}


def _extract_syscall(event: dict[str, Any]) -> dict[str, Any]:
    """Extract syscall information from supported event structures."""

    raw = event.get("raw", {})
    if not isinstance(raw, dict):
        raw = {}

    source = raw.get("process_kprobe") or raw.get("syscall") or {}

    if not isinstance(source, dict):
        source = {}

    name = (
        source.get("syscall_name")
        or source.get("function_name")
        or source.get("name")
        or raw.get("syscall_name")
        or event.get("syscall_name")
    )

    if isinstance(name, str):
        name = name.removeprefix("sys_")

    arguments = (
        source.get("args")
        or source.get("arguments")
        or raw.get("syscall_args")
        or []
    )

    return_value = (
        source.get("return")
        if "return" in source
        else source.get("return_value")
    )

    return {
        "name": name,
        "arguments": arguments,
        "return_value": return_value,
    }


def map_to_mitre(event: dict[str, Any]) -> dict[str, Any]:
    """
    Enrich a normalized eBPF event with syscall and MITRE information.

    A mapping is a candidate for investigation, not proof of malicious
    activity.
    """

    if not isinstance(event, dict):
        raise TypeError("Input event must be a dictionary")

    result = dict(event)

    process = event.get("process", {})
    if not isinstance(process, dict):
        process = {}

    binary = process.get("binary") or ""
    executable = PurePosixPath(str(binary)).name.lower()

    syscall = _extract_syscall(event)

    result["mitre_schema_version"] = "1.0"
    result["syscall"] = syscall

    rule = None
    evidence = []

    if event.get("event_type") == "process_exec":
        rule = MITRE_RULES.get(executable)

        if rule:
            evidence.append({
                "field": "process.binary",
                "value": binary,
            })

    if not rule and syscall["name"]:
        rule = SYSCALL_RULES.get(syscall["name"])

        if rule:
            evidence.append({
                "field": "syscall.name",
                "value": syscall["name"],
            })

    if rule:
        result["mapping_status"] = "candidate"
        result["mitre"] = {
            "framework": "MITRE ATT&CK Enterprise",
            "tactic": rule["tactic"],
            "technique": rule["technique"],
            "confidence": "low",
            "assessment": "requires_context",
            "evidence": evidence,
        }
    else:
        result["mapping_status"] = "unmapped"
        result["mitre"] = None

    return result
