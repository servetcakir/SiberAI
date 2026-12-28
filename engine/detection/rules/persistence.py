import re

from engine.detection.rules.common import REMOTE_ADDRESS, SCRIPT_TOOL, contains_in_order, detection, has_switch, has_word, is_program
from engine.detection.rules.powershell import is_powershell, powershell_text
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_RUN_KEY = re.compile(r"\\(?:software\\microsoft\\windows\\currentversion\\)?run(?:once)?(?:\\|\s|\"|$)", re.IGNORECASE)

_CHANGE_PROPERTY = re.compile(r"\b(?:set|new)-itemproperty\b", re.IGNORECASE)
_RUN_KEY_PATH = re.compile(r"\\currentversion\\run(?:once)?(?!\w)", re.IGNORECASE)

_POWERSHELL_NAME = re.compile(r"\b(?:powershell|pwsh)\b", re.IGNORECASE)
# A hidden window alone is common in ordinary tasks. Code packed into the command is not.
_INLINE_CODE = re.compile(
    r"\b(?:iex|invoke-expression|frombase64string)\b|\s-e(?:c|nc|ncodedcommand)?\s+[a-z0-9+/=]{16}"
    r"|\.download(?:string|data|file)\b",
    re.IGNORECASE,
)
_SYSTEM_ACCOUNT = re.compile(r"/ru\s+[\"']?(?:nt authority\\)?system\b", re.IGNORECASE)
_SERVICE_PROGRAM = re.compile(r"\bbinpath\s*=", re.IGNORECASE)


def detect_scheduled_task(event: SecurityEvent) -> Detection | None:
    command_line = event.command_line or ""
    if not is_program(event, "schtasks.exe") or not has_switch(command_line, "create"):
        return None
    return detection(
        event, "DET-PERSIST-001", "Scheduled task creation observed", Severity.MEDIUM, 65,
        "Schtasks was used to create a scheduled task; confirm that the task and creator are authorized.",
        ["T1053.005"], ("process", "parent_process", "command_line", "user"),
    )


def detect_registry_run_key(event: SecurityEvent) -> Detection | None:
    command_line = event.command_line or ""
    changed = (
        is_program(event, "reg.exe") and has_word(command_line, "add") and _RUN_KEY.search(command_line)
    ) or (is_powershell(event) and contains_in_order(
        powershell_text(event), _CHANGE_PROPERTY, _RUN_KEY_PATH
    ))
    if not changed:
        return None
    return detection(
        event, "DET-PERSIST-002", "Registry Run key modification observed", Severity.HIGH, 80,
        "A command added or changed a value in a Run or RunOnce key, which starts programs at sign-in.",
        ["T1547.001"], ("process", "parent_process", "command_line", "user"),
    )


def detect_scheduled_code(event: SecurityEvent) -> Detection | None:
    command_line = event.command_line or ""
    if not is_program(event, "schtasks.exe") or not has_switch(command_line, "create", "change") or not (
        contains_in_order(command_line, _POWERSHELL_NAME, _INLINE_CODE)
        or contains_in_order(command_line, SCRIPT_TOOL, REMOTE_ADDRESS)
    ):
        return None
    return detection(
        event, "DET-PERSIST-003", "Scheduled task runs hidden or remote code", Severity.HIGH, 84,
        "A scheduled task carries packed code or fetches a script from the internet instead of starting a program.",
        ["T1053.005"], ("process", "parent_process", "command_line", "user"),
    )


def detect_service_command(event: SecurityEvent) -> Detection | None:
    command_line = event.command_line or ""
    if (
        not is_program(event, "sc.exe")
        or not (has_word(command_line, "create") or has_word(command_line, "config"))
        or not contains_in_order(command_line, _SERVICE_PROGRAM, SCRIPT_TOOL)
    ):
        return None
    return detection(
        event, "DET-PERSIST-004", "Service command starts a script tool", Severity.HIGH, 82,
        "A command set a Windows service to start a script tool instead of its own program.",
        ["T1543.003"], ("process", "parent_process", "command_line", "user"),
    )


def detect_remote_system_task(event: SecurityEvent) -> Detection | None:
    command_line = event.command_line or ""
    if (
        not is_program(event, "schtasks.exe")
        or not has_switch(command_line, "create", "change")
        or not has_switch(command_line, "s")
        or not _SYSTEM_ACCOUNT.search(command_line)
        or not SCRIPT_TOOL.search(command_line)
    ):
        return None
    return detection(
        event, "DET-LATERAL-001", "Task created on another computer as SYSTEM", Severity.HIGH, 78,
        "A command made another computer run a script tool with full rights. Some administrators do this too.",
        ["T1053.005", "T1021.002"], ("process", "parent_process", "command_line", "user"),
    )
