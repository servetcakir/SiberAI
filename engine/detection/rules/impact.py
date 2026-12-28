import re

from engine.detection.rules.common import contains_in_order, detection, is_program
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_SHADOW_COPY = re.compile(r"\bshadowcopy\b", re.IGNORECASE)
_DELETE = re.compile(r"\bdelete\b", re.IGNORECASE)
_RECOVERY_COMMANDS = (
    ("vssadmin.exe", re.compile(r"\bdelete\s+shadows\b", re.IGNORECASE)),
    ("wbadmin.exe", re.compile(r"\bdelete\s+(?:catalog|systemstatebackup|backup)\b", re.IGNORECASE)),
    ("bcdedit.exe", re.compile(r"\brecoveryenabled\s+(?:no|off|false|0)\b", re.IGNORECASE)),
)


def detect_recovery_removal(event: SecurityEvent) -> Detection | None:
    command_line = event.command_line or ""
    removed = any(
        is_program(event, name) and pattern.search(command_line) for name, pattern in _RECOVERY_COMMANDS
    ) or (is_program(event, "wmic.exe") and contains_in_order(command_line, _SHADOW_COPY, _DELETE))
    if not removed:
        return None
    return detection(
        event, "DET-IMPACT-001", "Backups or recovery options removed", Severity.HIGH, 88,
        "A command deleted backups or turned off Windows recovery. Ransomware often does this before encrypting files.",
        ["T1490"], ("process", "parent_process", "command_line", "user"),
    )
