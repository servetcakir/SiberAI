"""Rules for getting administrator rights without the Windows prompt (UAC bypass)."""

import re

from engine.detection.rules.common import SCRIPT_TOOL, detection, has_switch, is_program, process_name, program_names
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_TECHNIQUES = ["T1548.002"]
_REGISTRY_FIELDS = ("process", "registry_key", "registry_value", "user")
_UAC_SWITCH = re.compile(r"\\policies\\system\\enablelua$", re.IGNORECASE)
_OFF = re.compile(r"^(?:dword \(0x0+\)|0)$", re.IGNORECASE)

# Some Windows programs get administrator rights without a prompt, and look up here what to open.
# A user's own value comes before the Windows value, so changing it runs another program with those rights.
_USER_CLASSES = r"^(?:hku\\[^\\]+_classes|(?:hku\\[^\\]+|hkcu)\\software\\classes)\\"
_WINDOWS_CLASS_COMMAND = re.compile(
    _USER_CLASSES + r"(?:mscfile|exefile|ms-settings|launcher\.systemsettings)\\"
    r"(?:shell\\(?:open|runas)\\command\\(?:\(default\)|delegateexecute|isolatedcommand)|curver\\\(default\))$",
    re.IGNORECASE,
)
# File managers and Store apps change these too, but they do not start a script tool.
_SHARED_CLASS_COMMAND = re.compile(
    _USER_CLASSES + r"(?:folder|appx[a-z0-9]+)\\shell\\open\\command\\\(default\)$", re.IGNORECASE
)
_CONTROL_PANEL_PATH = re.compile(
    r"^(?:hku\\[^\\]+|hkcu)\\software\\microsoft\\windows\\currentversion\\app paths\\control\.exe\\\(default\)$", re.IGNORECASE
)
_NORMAL_PROGRAM_COMMAND = '"%1" %*'
_USER_WINDOWS_FOLDER = re.compile(
    r"^(?:hku\\[^\\]+|hkcu)\\(?:volatile )?environment\\(?:windir|systemroot)$", re.IGNORECASE
)
# Windows removes the space when it checks the folder, so programs here look like Windows programs.
_FAKE_WINDOWS_FOLDER = re.compile(r"^(?:\\\\\?\\)?[a-z]:\\windows +\\", re.IGNORECASE)

# These run with administrator rights and do not start command tools by themselves.
# Task Manager and msconfig are not here, because people start a command prompt from them.
_ELEVATED_PROGRAMS = frozenset({
    "fodhelper.exe", "computerdefaults.exe", "eventvwr.exe", "compmgmtlauncher.exe", "sdclt.exe", "wsreset.exe",
    "slui.exe", "changepk.exe", "cliconfg.exe", "mcx2prov.exe", "sysprep.exe", "pkgmgr.exe", "dism.exe", "winsat.exe",
    "taskhostw.exe", "werfault.exe",
})
_COMMAND_TOOLS = frozenset({"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"})
# Parts of Windows that start any program they are given with administrator rights, without a prompt.
_ELEVATED_COMPONENT = re.compile(
    r"/processid:\{(?:3e5fc7f9-9a51-4367-9063-a120244fbec7|d2e7041b-2927-42fb-8e9f-7ce93b6dc937"
    r"|bd54c901-076b-434e-b6c7-17c531f4ab41)\}",
    re.IGNORECASE,
)
_HELPERS = frozenset({"werfault.exe", "conhost.exe"})
_EXTRACT_TO_WINDOWS = re.compile(r"/extract:[\"']?(?:[a-z]:\\windows|%(?:windir|systemroot)%)(?=$|[\\\s\"'])", re.IGNORECASE)


def detect_uac_turned_off(event: SecurityEvent) -> Detection | None:
    if not _UAC_SWITCH.search(event.registry_key or "") or not _OFF.search((event.registry_value or "").strip()):
        return None
    return detection(
        event, "DET-UAC-001", "Administrator prompt turned off", Severity.HIGH, 82,
        "A registry change turns off the Windows prompt that asks before a program gets administrator rights.",
        _TECHNIQUES, _REGISTRY_FIELDS,
    )


def detect_redirected_command(event: SecurityEvent) -> Detection | None:
    key, value = event.registry_key or "", (event.registry_value or "").strip()
    if _WINDOWS_CLASS_COMMAND.search(key) or _CONTROL_PANEL_PATH.search(key):
        redirected = value != _NORMAL_PROGRAM_COMMAND
    else:
        redirected = _SHARED_CLASS_COMMAND.search(key) is not None and SCRIPT_TOOL.search(value) is not None
    if not redirected:
        return None
    return detection(
        event, "DET-UAC-002", "Windows command redirected for one user", Severity.HIGH, 86,
        "A registry change makes a Windows program open something else for this user. "
        "Attackers use it to get administrator rights without a prompt.",
        _TECHNIQUES, _REGISTRY_FIELDS,
    )


def detect_moved_windows_folder(event: SecurityEvent) -> Detection | None:
    if not _USER_WINDOWS_FOLDER.search(event.registry_key or "") or not (event.registry_value or "").strip():
        return None
    return detection(
        event, "DET-UAC-003", "Windows folder redirected for one user", Severity.HIGH, 86,
        "A user setting points the Windows folder somewhere else, so Windows tasks can start another program "
        "with administrator rights.",
        _TECHNIQUES, _REGISTRY_FIELDS,
    )


def detect_fake_windows_folder(event: SecurityEvent) -> Detection | None:
    path = event.file_path or str((event.raw or {}).get("Image") or "")
    if not _FAKE_WINDOWS_FOLDER.search(path):
        return None
    return detection(
        event, "DET-UAC-004", "Fake Windows folder used", Severity.HIGH, 90,
        "A program used a folder named like the Windows folder, but with a space at the end. "
        "Windows can mistake it for the real one.",
        [*_TECHNIQUES, "T1036.005"], ("process", "file_path", "command_line", "user"), {"path": path},
    )


def detect_elevated_program_command(event: SecurityEvent) -> Detection | None:
    parent = process_name(event.parent_process)
    names = program_names(event)
    if parent == "dllhost.exe":
        parent_command = str((event.raw or {}).get("ParentCommandLine") or "")
        unusual = _ELEVATED_COMPONENT.search(parent_command) is not None and names.isdisjoint(_HELPERS)
    else:
        unusual = parent in _ELEVATED_PROGRAMS and not names.isdisjoint(_COMMAND_TOOLS)
    if not unusual:
        return None
    return detection(
        event, "DET-UAC-005", "Windows program with administrator rights started something unusual", Severity.HIGH, 84,
        "A Windows program that gets administrator rights without a prompt started a program it does not normally start.",
        _TECHNIQUES, ("process", "parent_process", "command_line", "user"),
    )


def detect_extract_to_windows(event: SecurityEvent) -> Detection | None:
    command = event.command_line or ""
    if not is_program(event, "wusa.exe") or not has_switch(command, "extract") or not _EXTRACT_TO_WINDOWS.search(command):
        return None
    return detection(
        event, "DET-UAC-006", "Update tool used to write into the Windows folder", Severity.HIGH, 85,
        "The Windows update tool unpacked files into the Windows folder. Updates are installed, not unpacked there.",
        _TECHNIQUES, ("process", "command_line", "parent_process", "user"),
    )
