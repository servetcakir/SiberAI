import re

from engine.detection.rules.common import contains_in_order, detection, has_switch, has_word, is_program
from engine.detection.rules.powershell import is_powershell, powershell_text
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_RUN_KEY = re.compile(r"\\(?:software\\microsoft\\windows\\currentversion\\)?run(?:once)?(?:\\|\s|\"|$)", re.IGNORECASE)

_CHANGE_PROPERTY = re.compile(r"\b(?:set|new)-itemproperty\b", re.IGNORECASE)
_RUN_KEY_PATH = re.compile(r"\\currentversion\\run(?:once)?(?!\w)", re.IGNORECASE)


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
