import re

from engine.detection.rules.common import contains_in_order, detection, has_switch, has_word, is_program
from engine.detection.rules.powershell import is_powershell, powershell_text
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_LSASS_TARGET = re.compile(r"(?<![\w.-])lsass(?:\.exe)?(?![\w.-])", re.IGNORECASE)

_COMSVCS = re.compile(r"\bcomsvcs\b", re.IGNORECASE)
_MINIDUMP = re.compile(r"\bminidump\b|#\+?0*24\b", re.IGNORECASE)


_PASSWORD_HIVE = re.compile(r"\b(?:hklm|hkey_local_machine)\\(?:sam|security)(?!\w)", re.IGNORECASE)
_PASSWORD_FILE = re.compile(r"[\\/]ntds\.dit\b|[\\/]config[\\/](?:sam|security)(?![\w.])", re.IGNORECASE)
_COPY_COMMAND = re.compile(r"\b(?:copy|copy-item|cp|move|move-item)\b", re.IGNORECASE)
_CREDENTIAL_COMMAND = re.compile(
    r"\b(?:sekurlsa|lsadump)::\w|\bkerberos::(?:golden|ptt|ptc|list|tgt)\b|\bprivilege::debug\b|\btoken::elevate\b"
    r"|\binvoke-mimikatz\b|\b(?:asktgt|asktgs|asreproast|kerberoast|tgtdeleg)\s+/\w",
    re.IGNORECASE,
)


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


def _copies_password_store(event: SecurityEvent) -> bool:
    command_line = event.command_line or ""
    if is_program(event, "reg.exe"):
        return (has_word(command_line, "save") or has_word(command_line, "export")) and (
            _PASSWORD_HIVE.search(command_line) is not None
        )
    if is_program(event, "ntdsutil.exe"):
        return has_word(command_line, "ifm")
    text = powershell_text(event)
    if not _PASSWORD_FILE.search(text):
        return False
    # Esentutl also repairs and checks this database. Only /y copies it.
    return (
        is_program(event, "xcopy.exe", "robocopy.exe")
        or (is_program(event, "esentutl.exe") and has_switch(command_line, "y"))
        or ((is_program(event, "cmd.exe") or is_powershell(event)) and _COPY_COMMAND.search(text) is not None)
    )


def detect_password_store_copy(event: SecurityEvent) -> Detection | None:
    if not _copies_password_store(event):
        return None
    return detection(
        event, "DET-CRED-003", "Windows password store copied", Severity.CRITICAL, 92,
        "A command copied the place where Windows keeps password hashes. "
        "Backups and new domain controllers can need this, so check who ran it.",
        ["T1003.002", "T1003.003", "T1003.004"], ("process", "parent_process", "command_line", "user"),
    )


def detect_credential_tool_command(event: SecurityEvent) -> Detection | None:
    if not _CREDENTIAL_COMMAND.search(powershell_text(event)):
        return None
    return detection(
        event, "DET-CRED-004", "Credential theft command used", Severity.CRITICAL, 96,
        "The command line uses commands of tools that steal passwords or Kerberos tickets.",
        ["T1003", "T1558"], ("process", "parent_process", "command_line", "user"),
    )
