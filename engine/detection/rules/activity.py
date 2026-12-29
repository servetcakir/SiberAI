"""Rules for what a running program does: files it creates, registry values it sets, names it looks up."""

import re

from engine.detection.rules.common import SCRIPT_EXTENSION, SCRIPT_TOOL, detection, process_name
from engine.detection.rules.office import OFFICE
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_PROGRAM_FILE = re.compile(
    r"\.(?:exe|dll|scr|com|pif|cpl|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk)$", re.IGNORECASE
)
_STARTUP_FOLDER = re.compile(r"\\start menu\\programs\\startup\\[^\\]+$", re.IGNORECASE)
_RUN_KEY = re.compile(r"\\microsoft\\windows\\currentversion\\run(?:once)?\\[^\\]+$", re.IGNORECASE)
# Office makes a shortcut for every opened document, and names some cache files after websites, such as "example.com".
_OFFICE_OWN_FILE = re.compile(
    r"\\appdata\\(?:roaming\\microsoft\\office\\recent\\[^\\]+\.lnk"
    r"|local\\microsoft\\office\\[\d.]+\\webservicecache\\allusers\\[^\\]+\.com)$",
    re.IGNORECASE,
)
# Installers such as OneDrive use RunOnce to delete their old files. The whole command must only delete.
_RUN_ONCE_KEY = re.compile(r"\\runonce\\[^\\]+$", re.IGNORECASE)
_DELETE_OLD_FILES = re.compile(
    r'^"?(?:[a-z]:\\windows\\system32\\)?cmd(?:\.exe)?"? /q /c (?:rmdir /s /q|del /q)'
    r' "[a-z]:\\users\\[^\\"&|<>^%]+\\appdata\\local\\[^"&|<>^%]+"$',
    re.IGNORECASE,
)
_DEFENDER_SWITCH = re.compile(
    r"\\windows defender\\(?:.*\\)?"
    r"(?:disableantispyware|disableantivirus|disablerealtimemonitoring|disablebehaviormonitoring"
    r"|disableioavprotection|disablescriptscanning|disableonaccessprotection)$",
    re.IGNORECASE,
)
_SCRIPT_FILE = re.compile(rf"{SCRIPT_EXTENSION}$", re.IGNORECASE)
# The System process creates a file here when another computer writes it through a shared folder.
_SYSTEM_FOLDER_PROGRAM = re.compile(
    r"^[a-z]:\\(?:windows|program files(?: \(x86\))?|programdata|inetpub)\\.*\.(?:exe|dll|aspx?|ashx|jsp|php)$",
    re.IGNORECASE,
)
_LOGGING_VALUES_OFF = (
    (re.compile(r"\\services\\eventlog\\start$", re.IGNORECASE), 4),
    (re.compile(r"\\autologger\\eventlog-(?:security|system|application)\\start$", re.IGNORECASE), 0),
    (re.compile(r"\\system\\audit\\processcreationincludecmdline_enabled$", re.IGNORECASE), 0),
    (re.compile(r"\\scriptblocklogging\\enablescriptblocklogging$", re.IGNORECASE), 0),
)
# Windows stops writing event logs when this key exists, because it thinks it runs from a setup disk.
_SETUP_MODE_KEY = re.compile(r"\\control\\minint(?:\\|$)", re.IGNORECASE)
_LOG_FILE_VALUE = re.compile(r"\\services\\eventlog\\(security|system|application)\\file$", re.IGNORECASE)
_LOGON_SCRIPT = re.compile(r"\\environment\\userinitmprlogonscript$", re.IGNORECASE)
_SERVICE_PROGRAM = re.compile(r"\\services\\[^\\]+\\imagepath$", re.IGNORECASE)
_NUMBER = re.compile(r"^(?:dword \((0x[0-9a-f]+)\)|(\d+))$", re.IGNORECASE)
_ON = re.compile(r"^(?:dword \(0x0*1\)|1)$", re.IGNORECASE)
_LOOKUP_TOOLS = frozenset({"mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe"})
# Windows itself makes these tools contact Microsoft, for example to update its certificate list.
_EXPECTED_DOMAINS = ("microsoft.com", "windowsupdate.com", "windows.com", "digicert.com")
_LOCAL_SUFFIXES = (".local", ".lan", ".internal", ".arpa")


def detect_office_program_file(event: SecurityEvent) -> Detection | None:
    path = event.file_path or ""
    if process_name(event.process) not in OFFICE or not _PROGRAM_FILE.search(path) or _OFFICE_OWN_FILE.search(path):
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
    if _SCRIPT_FILE.search(path):
        return detection(
            event, "DET-FILE-003", "Script added to the Startup folder", Severity.HIGH, 80,
            "A script in the Startup folder runs at every sign-in. Installers normally add a shortcut instead.",
            ["T1547.001"], ("process", "file_path", "user"),
        )
    return detection(
        event, "DET-FILE-002", "Program added to the Startup folder", Severity.MEDIUM, 70,
        "A file in the Startup folder runs at every sign-in. Some installers add shortcuts there too.",
        ["T1547.001"], ("process", "file_path", "user"),
    )


def detect_remotely_copied_program(event: SecurityEvent) -> Detection | None:
    if process_name(event.process) != "system" or not _SYSTEM_FOLDER_PROGRAM.search(event.file_path or ""):
        return None
    return detection(
        event, "DET-FILE-004", "Program copied in from another computer", Severity.HIGH, 75,
        "Another computer wrote a program into a system folder through a shared folder. "
        "Software deployment tools do this too, so check where it came from.",
        ["T1021.002", "T1570"], ("process", "file_path", "user"),
    )


def detect_run_value(event: SecurityEvent) -> Detection | None:
    """A Run key set by any program. The command-line rule only sees reg.exe and PowerShell."""

    key, value = event.registry_key or "", (event.registry_value or "").strip()
    if not _RUN_KEY.search(key) or not value:
        return None
    only_deletes = _RUN_ONCE_KEY.search(key) is not None and _DELETE_OLD_FILES.search(value) is not None
    if SCRIPT_TOOL.search(value) and not only_deletes:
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


def _number(value: str | None) -> int | None:
    match = _NUMBER.search((value or "").strip())
    if match is None:
        return None
    return int(match[1], 16) if match[1] else int(match[2])


def _logging_impaired(event: SecurityEvent) -> bool:
    key = event.registry_key or ""
    if _SETUP_MODE_KEY.search(key):
        return True
    log = _LOG_FILE_VALUE.search(key)
    if log is not None:
        # Moving a log to another drive is normal. Giving it another name hides it.
        return process_name(event.registry_value) not in {"", f"{log[1].casefold()}.evtx"}
    number = _number(event.registry_value)
    return any(number == off and pattern.search(key) for pattern, off in _LOGGING_VALUES_OFF)


def detect_logging_registry_change(event: SecurityEvent) -> Detection | None:
    if not _logging_impaired(event):
        return None
    return detection(
        event, "DET-REG-004", "Windows logging turned off or redirected in the registry", Severity.HIGH, 86,
        "A registry change stops Windows from recording events, or sends a log to a file with another name.",
        ["T1562.002"], ("process", "registry_key", "registry_value", "user"),
    )


def detect_logon_script_value(event: SecurityEvent) -> Detection | None:
    if not _LOGON_SCRIPT.search(event.registry_key or "") or not (event.registry_value or "").strip():
        return None
    return detection(
        event, "DET-REG-005", "Logon script set in the registry", Severity.HIGH, 80,
        "A registry value makes Windows run a script whenever this user signs in.",
        ["T1037.001"], ("process", "registry_key", "registry_value", "user"),
    )


def detect_service_script_value(event: SecurityEvent) -> Detection | None:
    if not _SERVICE_PROGRAM.search(event.registry_key or "") or not SCRIPT_TOOL.search(event.registry_value or ""):
        return None
    return detection(
        event, "DET-REG-006", "Service set to start a script tool", Severity.HIGH, 84,
        "A Windows service was set to start a script tool instead of its own program.",
        ["T1543.003"], ("process", "registry_key", "registry_value", "user"),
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
