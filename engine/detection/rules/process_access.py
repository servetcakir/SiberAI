"""Rules for one program acting on another: starting code inside it, or reading LSASS memory."""

import re
from pathlib import PureWindowsPath

from engine.detection.rules.common import detection
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


# Windows and Defender do these things as part of their work. The full path is checked,
# because writing a program to these folders already needs administrator rights.
_WINDOWS_CORE = re.compile(
    r"^[a-z]:\\windows\\system32\\(?:csrss|wininit|winlogon|smss|services|lsass|dwm|svchost)\.exe$", re.IGNORECASE
)
_DEFENDER = re.compile(
    r"^[a-z]:\\(?:program files\\windows defender|programdata\\microsoft\\windows defender\\platform)\\.*\.exe$",
    re.IGNORECASE,
)
_INSTALLED_PROGRAM = re.compile(r"^[a-z]:\\program files(?: \(x86\))?\\", re.IGNORECASE)
_LOAD_LIBRARY = re.compile(r"!loadlibrary", re.IGNORECASE)
# Closing a console window and attaching a debugger also start a thread in another program.
_ORDINARY_START = re.compile(r"!(?:ctrlroutine|dbguiremotebreakin)$", re.IGNORECASE)
# Every call into Windows passes through these first.
_ENTRY_MODULES = frozenset({"ntdll.dll", "kernelbase.dll", "kernel32.dll", "wow64.dll", "wow64win.dll", "wow64cpu.dll"})
_DUMP_MODULES = frozenset({"dbghelp.dll", "dbgcore.dll"})


def _source_path(event: SecurityEvent) -> str:
    return str((event.raw or {}).get("SourceImage") or "")


def _is_expected(event: SecurityEvent) -> bool:
    path = _source_path(event)
    return _WINDOWS_CORE.search(path) is not None or _DEFENDER.search(path) is not None


def detect_code_injection(event: SecurityEvent) -> Detection | None:
    start = event.thread_start or ""
    if _is_expected(event) or _ORDINARY_START.search(start):
        return None
    loads_library = _LOAD_LIBRARY.search(start) is not None
    # Code that was written into memory does not belong to any file.
    outside_files = not start and "StartModule" in (event.raw or {})
    if (loads_library or outside_files) and not _INSTALLED_PROGRAM.search(_source_path(event)):
        return detection(
            event, "DET-INJECT-002", "Code injected into another program", Severity.HIGH, 87,
            "A program made another program load a library or run code that is not in any file. "
            "Attackers do this to hide inside a trusted program.",
            ["T1055.001"] if loads_library else ["T1055"], ("process", "target_process", "thread_start", "user"),
        )
    return detection(
        event, "DET-INJECT-001", "Program started code in another program", Severity.MEDIUM, 62,
        "A program started a thread in another program. Overlays, debuggers and security tools do this too.",
        ["T1055"], ("process", "target_process", "thread_start", "user"),
    )


def _call_modules(event: SecurityEvent) -> list[str]:
    """Modules the call passed through, nearest to Windows first. Memory outside any file is "unknown"."""

    names = []
    for part in str((event.raw or {}).get("CallTrace") or "").split("|"):
        if part.strip():
            path = part.strip().rpartition("+")[0] or part.strip()
            names.append("unknown" if path.casefold().startswith("unknown") else PureWindowsPath(path).name.casefold())
    return names


def detect_lsass_memory_read(event: SecurityEvent) -> Detection | None:
    if _is_expected(event):
        return None
    modules = _call_modules(event)
    # .NET programs also show unknown memory, but their call passes through a .NET library first.
    caller = next((name for name in modules if name not in _ENTRY_MODULES), None)
    fields = ("process", "target_process", "access_rights", "user")
    if caller == "unknown" or not _DUMP_MODULES.isdisjoint(modules):
        return detection(
            event, "DET-CRED-006", "LSASS memory read in a suspicious way", Severity.CRITICAL, 93,
            "LSASS holds the passwords of signed-in users. "
            + ("The code that opened it is not in any file." if caller == "unknown"
               else "The program opened it with the Windows function that saves memory to a file."),
            ["T1003.001"], fields,
        )
    return detection(
        event, "DET-CRED-005", "Program can read LSASS memory", Severity.MEDIUM, 64,
        "LSASS holds the passwords of signed-in users. Some monitoring and support tools also open it this way.",
        ["T1003.001"], fields,
    )
