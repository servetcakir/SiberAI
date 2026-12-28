import re

from engine.detection.rules.common import detection, has_switch, process_name, program_names
from engine.detection.rules.powershell import POWERSHELL, runs_command_or_file
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe"}
_INTERPRETERS = {*POWERSHELL, "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
_SCRIPT_FILE = re.compile(r"\.(?:ps1|vbs|vbe|js|jse|wsf|hta)(?:[\s\"']|$)", re.IGNORECASE)


def _has_interpreter_execution(process: str, event: SecurityEvent) -> bool:
    command_line = event.command_line or ""
    if process in POWERSHELL:
        return runs_command_or_file(event)
    if process == "cmd.exe":
        return has_switch(command_line, "c", "k")
    if process in {"wscript.exe", "cscript.exe", "mshta.exe"}:
        return _SCRIPT_FILE.search(command_line) is not None
    return False


def detect_office_shell(event: SecurityEvent) -> Detection | None:
    if process_name(event.parent_process) not in _OFFICE or not any(
        _has_interpreter_execution(name, event) for name in program_names(event) & _INTERPRETERS
    ):
        return None
    return detection(
        event, "DET-OFFICE-001", "Office application spawned a command interpreter", Severity.HIGH, 78,
        "An Office application created a shell or script interpreter with an explicit command or script target.",
        ["T1204.002", "T1059"], ("process", "parent_process", "command_line"),
    )
