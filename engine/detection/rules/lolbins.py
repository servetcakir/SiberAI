import re

from engine.detection.rules.common import REMOTE_ADDRESS, detection, has_switch, is_program, process_name, program_names
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_SCRIPT_PROTOCOL = re.compile(r"(?:javascript|vbscript)\s*:", re.IGNORECASE)

_REMOTE_REGISTRATION = re.compile(r"[-/]i:[\"']?(?:https?|ftp)://", re.IGNORECASE)
_INJECT = re.compile(r"/injectrunning\b", re.IGNORECASE)
# Windows Update passes only a file name or a path inside the Windows folder.
_UPDATE_DLL = re.compile(r"/updatedeploymentprovider\s+[\"']?(?![a-z]:\\windows\\)(?:[a-z]:|\\)\\", re.IGNORECASE)
_PROVIDER_DLL = re.compile(
    r"-path\s+[\"']?(?![a-z]:\\(?:windows|program files(?: \(x86\))?)\\)(?:[a-z]:|\\)\\", re.IGNORECASE
)
_NO_INSTALL_LOG = re.compile(r"/logfile=(?=$|\s)", re.IGNORECASE)
_NO_INSTALL_OUTPUT = re.compile(r"/logtoconsole=false\b", re.IGNORECASE)
_COMMAND_TOOLS = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
})


def detect_certutil(event: SecurityEvent) -> Detection | None:
    command_line = event.command_line or ""
    if not is_program(event, "certutil.exe"):
        return None
    remote = REMOTE_ADDRESS.search(command_line) is not None and has_switch(command_line, "urlcache", "verifyctl")
    decode = has_switch(command_line, "decode", "decodehex")
    if not remote and not decode:
        return None
    techniques = (["T1105"] if remote else []) + (["T1140"] if decode else [])
    return detection(
        event, "DET-LOL-001", "Suspicious certutil transfer or decode operation", Severity.MEDIUM, 68,
        "Certutil was used with command-line behavior capable of retrieving or decoding content.",
        techniques, ("process", "parent_process", "command_line"),
    )


def detect_mshta(event: SecurityEvent) -> Detection | None:
    command_line = event.command_line or ""
    if not is_program(event, "mshta.exe") or not (REMOTE_ADDRESS.search(command_line) or _SCRIPT_PROTOCOL.search(command_line)):
        return None
    return detection(
        event, "DET-LOL-002", "MSHTA launched remote or inline script content", Severity.HIGH, 82,
        "MSHTA was invoked with a remote resource or script protocol rather than a local HTA file.",
        ["T1218.005"], ("process", "parent_process", "command_line"),
    )


def detect_rundll32(event: SecurityEvent) -> Detection | None:
    command_line = event.command_line or ""
    if not is_program(event, "rundll32.exe") or not _SCRIPT_PROTOCOL.search(command_line):
        return None
    return detection(
        event, "DET-LOL-003", "Rundll32 invoked script-protocol content", Severity.HIGH, 84,
        "Rundll32 was invoked with a JavaScript or VBScript protocol command line.",
        ["T1218.011"], ("process", "parent_process", "command_line"),
    )


def detect_bitsadmin(event: SecurityEvent) -> Detection | None:
    command_line = event.command_line or ""
    if (
        not is_program(event, "bitsadmin.exe")
        or not has_switch(command_line, "transfer", "addfile")
        or not REMOTE_ADDRESS.search(command_line)
    ):
        return None
    return detection(
        event, "DET-LOL-004", "Bitsadmin downloaded a file", Severity.HIGH, 76,
        "Bitsadmin fetched a file from the internet. Windows keeps this old tool, but few programs still use it.",
        ["T1197", "T1105"], ("process", "parent_process", "command_line", "user"),
    )


def _loads_foreign_code(event: SecurityEvent) -> bool:
    command_line = event.command_line or ""
    if is_program(event, "regsvr32.exe"):
        return _REMOTE_REGISTRATION.search(command_line) is not None
    if is_program(event, "mavinject.exe", "mavinject32.exe", "mavinject64.exe"):
        return _INJECT.search(command_line) is not None and process_name(event.parent_process) != "appvclient.exe"
    if is_program(event, "wuauclt.exe"):
        return _UPDATE_DLL.search(command_line) is not None
    if is_program(event, "register-cimprovider.exe"):
        return _PROVIDER_DLL.search(command_line) is not None
    return is_program(event, "installutil.exe") and (
        _NO_INSTALL_LOG.search(command_line) is not None and _NO_INSTALL_OUTPUT.search(command_line) is not None
    )


def detect_foreign_code_loader(event: SecurityEvent) -> Detection | None:
    if not _loads_foreign_code(event):
        return None
    return detection(
        event, "DET-LOL-005", "Windows tool used to run outside code", Severity.HIGH, 85,
        "A trusted Windows tool was told to load code in a way that attackers use to avoid security checks.",
        ["T1218"], ("process", "parent_process", "command_line", "user"),
    )


def detect_help_file_command(event: SecurityEvent) -> Detection | None:
    if process_name(event.parent_process) != "hh.exe" or program_names(event).isdisjoint(_COMMAND_TOOLS):
        return None
    return detection(
        event, "DET-LOL-006", "Help file started a command tool", Severity.HIGH, 83,
        "The Windows help viewer started a command tool. A normal help file only shows text.",
        ["T1218.001"], ("process", "parent_process", "command_line", "user"),
    )
