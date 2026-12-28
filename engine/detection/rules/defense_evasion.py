import re

from engine.detection.rules.common import detection, has_switch, has_word, is_program, original_name, process_name
from engine.detection.rules.powershell import is_powershell, powershell_text
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_DISABLE_DEFENDER = re.compile(
    r"\bset-mppreference\b(?=.*(?<!\w)-disablerealtimemonitoring(?:\s+|:)(?:\$?true|1)\b)",
    re.IGNORECASE,
)

_CLEAR_LOG_COMMAND = re.compile(r"\b(?:clear-eventlog|remove-eventlog)\b", re.IGNORECASE)
_CLEAR_LOG_ARGUMENT = re.compile(r"(?:^|\s)(?:cl|clear-log)\s+\S", re.IGNORECASE)
_AUDIT_OFF = re.compile(r"/(?:success|failure):disable\b", re.IGNORECASE)
_SET_MAIN_LOG = re.compile(
    r"(?:^|\s)(?:sl|set-log)\s+\"?(security|system|application|microsoft-windows-(?:sysmon|powershell)/operational)(?=$|[\s\"])",
    re.IGNORECASE,
)
_LOG_DISABLED = re.compile(r"/e(?:nabled)?:f(?:alse)?\b", re.IGNORECASE)
_LOG_FILE_NAME = re.compile(r"/(?:lfn|logfilename):\"?([^\"]+?\.evtx)\b", re.IGNORECASE)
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


def _weakens_logging(event: SecurityEvent) -> bool:
    command_line = event.command_line or ""
    if is_program(event, "auditpol.exe"):
        return has_switch(command_line, "remove", "clear") or (
            has_switch(command_line, "set") and _AUDIT_OFF.search(command_line) is not None
        )
    if is_program(event, "wevtutil.exe") and (log := _SET_MAIN_LOG.search(command_line)):
        renamed = _LOG_FILE_NAME.search(command_line)
        return _LOG_DISABLED.search(command_line) is not None or (
            renamed is not None and process_name(renamed[1]) != f"{log[1].casefold().replace('/', '%4')}.evtx"
        )
    return is_program(event, "sc.exe", "net.exe", "net1.exe") and has_word(command_line, "eventlog") and (
        has_word(command_line, "stop") or has_word(command_line, "disabled")
    )


def detect_logging_impairment(event: SecurityEvent) -> Detection | None:
    if not _weakens_logging(event):
        return None
    return detection(
        event, "DET-DEFENSE-004", "Windows logging turned off by a command", Severity.HIGH, 82,
        "A command turned off part of Windows logging or sent a log to a file with another name.",
        ["T1562.002"], ("process", "parent_process", "command_line", "user"),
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
