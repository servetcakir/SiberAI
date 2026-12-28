import re

from engine.detection.rules.common import detection, is_program, original_name, process_name
from engine.detection.rules.powershell import is_powershell, powershell_text
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_DISABLE_DEFENDER = re.compile(
    r"\bset-mppreference\b(?=.*(?<!\w)-disablerealtimemonitoring(?:\s+|:)(?:\$?true|1)\b)",
    re.IGNORECASE,
)

_CLEAR_LOG_COMMAND = re.compile(r"\b(?:clear-eventlog|remove-eventlog)\b", re.IGNORECASE)
_CLEAR_LOG_ARGUMENT = re.compile(r"(?:^|\s)(?:cl|clear-log)\s+\S", re.IGNORECASE)
# Built-in tools attackers copy under another name so that rules on the file name miss them.
_OFTEN_RENAMED = frozenset({
    "powershell.exe", "pwsh.exe", "cmd.exe", "certutil.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "wscript.exe", "cscript.exe", "reg.exe", "schtasks.exe", "vssadmin.exe", "wevtutil.exe", "bitsadmin.exe",
})


def detect_defender_impairment(event: SecurityEvent) -> Detection | None:
    if not is_powershell(event) or not _DISABLE_DEFENDER.search(powershell_text(event)):
        return None
    return detection(
        event, "DET-DEFENSE-001", "Windows Defender real-time monitoring disable attempt", Severity.CRITICAL, 94,
        "PowerShell attempted to explicitly disable Windows Defender real-time monitoring.",
        ["T1562.001"], ("process", "parent_process", "command_line", "user"),
    )


def detect_event_log_clearing(event: SecurityEvent) -> Detection | None:
    cleared = (
        is_program(event, "wevtutil.exe") and _CLEAR_LOG_ARGUMENT.search(event.command_line or "")
    ) or (is_powershell(event) and _CLEAR_LOG_COMMAND.search(powershell_text(event)))
    if not cleared:
        return None
    return detection(
        event, "DET-DEFENSE-002", "Windows event log cleared", Severity.HIGH, 83,
        "A command cleared a Windows event log, which removes evidence of earlier activity.",
        ["T1070.001"], ("process", "parent_process", "command_line", "user"),
    )


def detect_renamed_tool(event: SecurityEvent) -> Detection | None:
    original, current = original_name(event), process_name(event.process)
    if original not in _OFTEN_RENAMED or not current or current == original:
        return None
    return detection(
        event, "DET-DEFENSE-003", "Windows tool running under another name", Severity.MEDIUM, 72,
        "The file name does not match the original name stored in the program.",
        ["T1036.003"], ("process", "original_file_name", "parent_process", "command_line"),
    )
