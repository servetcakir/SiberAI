"""Rules for what a running program does: files it creates, registry values it sets, names it looks up."""

import re

from engine.detection.rules.common import detection, process_name
from engine.detection.rules.office import OFFICE
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_PROGRAM_FILE = re.compile(
    r"\.(?:exe|dll|scr|com|pif|cpl|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk)$", re.IGNORECASE
)
_STARTUP_FOLDER = re.compile(r"\\start menu\\programs\\startup\\[^\\]+$", re.IGNORECASE)
_RUN_KEY = re.compile(r"\\microsoft\\windows\\currentversion\\run(?:once)?\\[^\\]+$", re.IGNORECASE)
_SCRIPT_TOOL = re.compile(
    r"\b(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?(?=$|[\s\"'])",
    re.IGNORECASE,
)
_DEFENDER_SWITCH = re.compile(
    r"\\windows defender\\(?:.*\\)?"
    r"(?:disableantispyware|disableantivirus|disablerealtimemonitoring|disablebehaviormonitoring"
    r"|disableioavprotection|disablescriptscanning|disableonaccessprotection)$",
    re.IGNORECASE,
)
_ON = re.compile(r"^(?:dword \(0x0*1\)|1)$", re.IGNORECASE)
_LOOKUP_TOOLS = frozenset({"mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe"})
# Windows itself makes these tools contact Microsoft, for example to update its certificate list.
_EXPECTED_DOMAINS = ("microsoft.com", "windowsupdate.com", "windows.com", "digicert.com")
_LOCAL_SUFFIXES = (".local", ".lan", ".internal", ".arpa")


def detect_office_program_file(event: SecurityEvent) -> Detection | None:
    if process_name(event.process) not in OFFICE or not _PROGRAM_FILE.search(event.file_path or ""):
        return None
    return detection(
        event, "DET-FILE-001", "Office application created a program or script", Severity.HIGH, 80,
        "An Office application wrote a file that Windows can run. Documents rarely need to do this.",
        ["T1204.002"], ("process", "file_path", "user"),
    )


def detect_startup_folder_file(event: SecurityEvent) -> Detection | None:
    path = event.file_path or ""
    if not _STARTUP_FOLDER.search(path) or not _PROGRAM_FILE.search(path):
        return None
    return detection(
        event, "DET-FILE-002", "Program added to the Startup folder", Severity.MEDIUM, 70,
        "A file in the Startup folder runs at every sign-in. Some installers add shortcuts there too.",
        ["T1547.001"], ("process", "file_path", "user"),
    )


def detect_run_value(event: SecurityEvent) -> Detection | None:
    """A Run key set by any program. The command-line rule only sees reg.exe and PowerShell."""

    if not _RUN_KEY.search(event.registry_key or "") or not (event.registry_value or "").strip():
        return None
    if _SCRIPT_TOOL.search(event.registry_value or ""):
        return detection(
            event, "DET-REG-002", "Run key set to start a script tool", Severity.HIGH, 84,
            "A registry Run value starts a script tool at every sign-in. Normal programs start themselves instead.",
            ["T1547.001"], ("process", "registry_key", "registry_value", "user"),
        )
    return detection(
        event, "DET-REG-001", "Program set to start at sign-in", Severity.MEDIUM, 66,
        "A program set a registry Run value. Many ordinary apps do this, so check which program it starts.",
        ["T1547.001"], ("process", "registry_key", "registry_value", "user"),
    )


def detect_defender_registry_switch(event: SecurityEvent) -> Detection | None:
    if not _DEFENDER_SWITCH.search(event.registry_key or "") or not _ON.search((event.registry_value or "").strip()):
        return None
    return detection(
        event, "DET-REG-003", "Windows Defender protection turned off in the registry", Severity.HIGH, 90,
        "A registry value that turns off a part of Windows Defender was switched on.",
        ["T1562.001"], ("process", "registry_key", "registry_value", "user"),
    )


def detect_script_tool_lookup(event: SecurityEvent) -> Detection | None:
    name = (event.dns_query or "").rstrip(".").casefold()
    if (
        process_name(event.process) not in _LOOKUP_TOOLS
        or "." not in name
        or name.endswith(_LOCAL_SUFFIXES)
        or any(name == domain or name.endswith(f".{domain}") for domain in _EXPECTED_DOMAINS)
    ):
        return None
    return detection(
        event, "DET-DNS-001", "Script tool looked up an internet address", Severity.MEDIUM, 67,
        "A built-in Windows script tool looked up an outside name. Attackers use these tools to fetch content.",
        ["T1071.004"], ("process", "dns_query", "dns_answer"),
    )
