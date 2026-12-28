import re

from engine.detection.rules.common import contains_in_order, detection, has_switch, is_program
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_LSASS_TARGET = re.compile(r"(?<![\w.-])lsass(?:\.exe)?(?![\w.-])", re.IGNORECASE)

_COMSVCS = re.compile(r"\bcomsvcs\b", re.IGNORECASE)
_MINIDUMP = re.compile(r"\bminidump\b|#\+?0*24\b", re.IGNORECASE)


def detect_lsass_memory_dump(event: SecurityEvent) -> Detection | None:
    command_line = event.command_line or ""
    if (
        not is_program(event, "procdump.exe", "procdump64.exe")
        or not has_switch(command_line, "ma")
        or not _LSASS_TARGET.search(command_line)
    ):
        return None
    return detection(
        event, "DET-CRED-001", "Full-memory dump of LSASS requested", Severity.CRITICAL, 96,
        "ProcDump requested a full-memory dump with LSASS explicitly named as the target.",
        ["T1003.001"], ("process", "parent_process", "command_line", "user"),
    )


def detect_comsvcs_memory_dump(event: SecurityEvent) -> Detection | None:
    if not is_program(event, "rundll32.exe") or not contains_in_order(
        event.command_line or "", _COMSVCS, _MINIDUMP
    ):
        return None
    return detection(
        event, "DET-CRED-002", "Process memory dump through comsvcs.dll", Severity.CRITICAL, 95,
        "Rundll32 called the MiniDump function of comsvcs.dll, a common way to copy LSASS memory. "
        "Check which process ID was dumped.",
        ["T1003.001", "T1218.011"], ("process", "parent_process", "command_line", "user"),
    )
