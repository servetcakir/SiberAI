import base64
import binascii
import re

from engine.detection.rules.common import detection, is_program
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


POWERSHELL = ("powershell.exe", "pwsh.exe")
MAX_DECODED_LENGTH = 2000


def _switch(name: str, shortest: str, *aliases: str) -> str:
    """Match a PowerShell switch and every shortened form PowerShell accepts."""

    forms = [name[:length] for length in range(len(name), len(shortest) - 1, -1)]
    return rf"(?<![^\s\"'])[-/\u2013\u2014\u2015](?:{'|'.join([*forms, *aliases])})(?=$|[\s:])"


_ENCODED = re.compile(
    _switch("encodedcommand", "en", "ec", "e") + r"(?:\s+|:)?[\"']?(?P<payload>[A-Za-z0-9+/=]*)", re.IGNORECASE
)
_FILE = re.compile(_switch("file", "f"), re.IGNORECASE)
_COMMAND = re.compile(_switch("command", "c"), re.IGNORECASE)
_BYPASS = re.compile(
    _switch("executionpolicy", "ex", "ep") + r"(?:\s+|:)[\"']?(?:bypass|unrestricted)(?!\w)", re.IGNORECASE
)
_HIDDEN = re.compile(_switch("windowstyle", "w") + r"(?:\s+|:)[\"']?(?:h(?:i(?:d(?:d(?:en?)?)?)?)?|1)(?!\w)", re.IGNORECASE)
_NONINTERACTIVE = re.compile(_switch("noninteractive", "noni"), re.IGNORECASE)
_DOWNLOAD = re.compile(
    r"\.download(?:string|data|file)\b|\b(?:invoke-webrequest|invoke-restmethod|iwr|irm|start-bitstransfer)\b",
    re.IGNORECASE,
)
_UNPACK = re.compile(r"\bfrombase64string\b", re.IGNORECASE)
_RUN_UNPACKED = re.compile(
    r"\b(?:deflatestream|gzipstream|invoke-expression|iex)\b|\bassembly\]::load\b", re.IGNORECASE
)
_EXECUTE = re.compile(r"\b(?:invoke-expression|iex)\b", re.IGNORECASE)


def is_powershell(event: SecurityEvent) -> bool:
    return is_program(event, *POWERSHELL)


def _host_options(command_line: str) -> str:
    """The part PowerShell reads as its own options. The rest belongs to the script or command."""

    ends = [match.end() for pattern in (_FILE, _COMMAND) if (match := pattern.search(command_line))]
    return command_line[:min(ends)] if ends else command_line


def runs_command_or_file(event: SecurityEvent) -> bool:
    command_line = event.command_line or ""
    return any(pattern.search(command_line) for pattern in (_FILE, _COMMAND, _ENCODED))


def decoded_command(event: SecurityEvent) -> str | None:
    """Decode an encoded command for reading and matching. Nothing is ever executed."""

    match = _ENCODED.search(_host_options(event.command_line or "")) if is_powershell(event) else None
    if match is None or not match["payload"]:
        return None
    try:
        payload = match["payload"].rstrip("=")
        text = base64.b64decode(payload + "=" * (-len(payload) % 4), validate=True).decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError):
        return None
    return text if text and text.replace("\r", "").replace("\n", "").replace("\t", "").isprintable() else None


def powershell_text(event: SecurityEvent) -> str:
    """The command line together with any decoded command, for rules that look at content."""

    return "\n".join(filter(None, (event.command_line, decoded_command(event))))


def detect_encoded_command(event: SecurityEvent) -> Detection | None:
    if not is_powershell(event) or not _ENCODED.search(_host_options(event.command_line or "")):
        return None
    decoded = decoded_command(event)
    return detection(
        event, "DET-PS-001", "Suspicious encoded PowerShell execution", Severity.HIGH, 85,
        "PowerShell was executed with an encoded-command switch. "
        + ("The decoded command is included as evidence." if decoded else "The payload could not be decoded."),
        ["T1059.001"], ("process", "command_line"),
        {"decoded_command": decoded[:MAX_DECODED_LENGTH]} if decoded else None,
    )


def detect_suspicious_options(event: SecurityEvent) -> Detection | None:
    options = _host_options(event.command_line or "")
    if not is_powershell(event) or sum(
        pattern.search(options) is not None for pattern in (_BYPASS, _HIDDEN, _NONINTERACTIVE)
    ) < 2:
        return None
    return detection(
        event, "DET-PS-002", "PowerShell launched with evasive options", Severity.MEDIUM, 70,
        "PowerShell combined multiple options commonly used to reduce visibility or bypass execution policy.",
        ["T1059.001", "T1562.001"], ("process", "command_line"),
    )


def detect_download_and_run(event: SecurityEvent) -> Detection | None:
    text = powershell_text(event)
    if not is_powershell(event) or not _DOWNLOAD.search(text) or not _EXECUTE.search(text):
        return None
    return detection(
        event, "DET-PS-003", "PowerShell downloaded and ran a script", Severity.MEDIUM, 74,
        "PowerShell fetched remote content and passed it to Invoke-Expression. Some installers do this too.",
        ["T1059.001", "T1105"], ("process", "parent_process", "command_line"),
    )


def detect_unpacked_code(event: SecurityEvent) -> Detection | None:
    text = powershell_text(event)
    if not is_powershell(event) or not _UNPACK.search(text) or not _RUN_UNPACKED.search(text):
        return None
    return detection(
        event, "DET-PS-004", "PowerShell unpacked and ran hidden code", Severity.HIGH, 84,
        "The command holds code packed as text, unpacks it in memory and runs it, so no script file is left behind.",
        ["T1059.001", "T1027"], ("process", "parent_process", "command_line"),
    )
