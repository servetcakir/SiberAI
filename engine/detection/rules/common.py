import re
from pathlib import PureWindowsPath
from typing import Any

from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


# Built-in tools that run scripts or commands. A service, task or Run value rarely needs to start one.
SCRIPT_TOOL = re.compile(
    r"\b(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?(?=$|[\s\"'])",
    re.IGNORECASE,
)
REMOTE_ADDRESS = re.compile(r"(?:https?|ftp)://", re.IGNORECASE)
SCRIPT_EXTENSION = r"\.(?:bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta)"


def process_name(value: str | None) -> str:
    return PureWindowsPath(value or "").name.casefold()


# Names Windows files carry inside them when they differ from the usual file name.
_ORIGINAL_NAMES = {"pwsh.dll": "pwsh.exe", "procdump": "procdump.exe"}


def original_name(event: SecurityEvent) -> str:
    """The name built into the program file. It survives renaming the file."""

    name = process_name(event.original_file_name)
    return _ORIGINAL_NAMES.get(name, name)


def program_names(event: SecurityEvent) -> set[str]:
    return {name for name in (process_name(event.process), original_name(event)) if name}


def is_program(event: SecurityEvent, *names: str) -> bool:
    return not program_names(event).isdisjoint(names)


def has_switch(command_line: str, *switches: str) -> bool:
    alternatives = "|".join(re.escape(switch) for switch in switches)
    return re.search(rf"(?<![\w-])[-/](?:{alternatives})(?=$|[\s:=])", command_line, re.IGNORECASE) is not None


def has_word(command_line: str, word: str) -> bool:
    return re.search(rf"(?<![\w-]){re.escape(word)}(?![\w-])", command_line, re.IGNORECASE) is not None


def contains_in_order(text: str, first: re.Pattern[str], then: re.Pattern[str]) -> bool:
    """Check for two parts in order. One pattern joined by ".*" gets very slow on long input."""

    start = first.search(text)
    return start is not None and then.search(text, start.end()) is not None


def evidence(event: SecurityEvent, *fields: str) -> dict[str, Any]:
    return {field: value for field in fields if (value := getattr(event, field)) is not None}


def detection(
    event: SecurityEvent,
    rule_id: str,
    title: str,
    severity: Severity,
    risk_score: int,
    description: str,
    mitre_techniques: list[str],
    evidence_fields: tuple[str, ...],
    extra_evidence: dict[str, Any] | None = None,
) -> Detection:
    return Detection(
        detection_id=f"{rule_id}:{event.event_id}",
        event_id=event.event_id,
        rule_id=rule_id,
        title=title,
        severity=severity,
        risk_score=risk_score,
        description=description,
        mitre_techniques=mitre_techniques,
        evidence={**evidence(event, *evidence_fields), **(extra_evidence or {})},
    )
