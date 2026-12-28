import re

from engine.detection.rules.common import detection, program_names
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


# Public tools made for attacks and security tests. A name is easy to change, so this only
# catches careless use. Other rules look at what a program does.
_ATTACK_TOOLS = (
    "mimikatz", "safetykatz", "rubeus", "seatbelt", "sharpview", "sharphound", "sharpup", "sharpdpapi",
    "purplesharp", "lazagne", "nanodump", "kerbrute", "inveigh", "winpeas", "winpeasx64", "crackmapexec", "netexec",
)
_TOOL_FILES = frozenset(f"{name}.exe" for name in _ATTACK_TOOLS)
_TOOL_IN_COMMAND = re.compile(rf"(?<![\w-])(?:{'|'.join(_ATTACK_TOOLS)})\.exe\b", re.IGNORECASE)


def detect_attack_tool(event: SecurityEvent) -> Detection | None:
    if program_names(event).isdisjoint(_TOOL_FILES) and not _TOOL_IN_COMMAND.search(event.command_line or ""):
        return None
    return detection(
        event, "DET-TOOL-001", "Known attack tool used", Severity.HIGH, 88,
        "The program or its command line names a public attack tool. Confirm whether a security test is running.",
        ["T1588.002"], ("process", "original_file_name", "parent_process", "command_line", "user"),
    )
