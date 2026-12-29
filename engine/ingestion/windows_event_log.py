import os
import subprocess
from xml.etree import ElementTree

from engine.ingestion.sysmon_xml import EVENT_NAMESPACE, SUPPORTED_EVENT_IDS


SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
PROCESS_ACCESS_ID = "10"
# The most events one query may return.
MAX_EVENTS = 500
# Process access is logged constantly, so ask Windows only for LSASS. The comparison is case-sensitive,
# and Windows versions write this path differently.
_LSASS_PATHS = tuple(
    rf"C:\{windows}\{system}\lsass.exe" for windows in ("Windows", "WINDOWS", "windows") for system in ("system32", "System32")
)
_EVENT_TAG = f"{{{EVENT_NAMESPACE}}}Event"


class WindowsEventLogError(RuntimeError):
    """Raised when the local Windows Event Log query cannot be completed."""


def split_event_xml(output: str) -> list[str]:
    """Separate standalone or wrapped wevtutil XML into individual events."""

    content = output.lstrip("\ufeff\n\r\t ")
    if not content:
        return []

    try:
        root = ElementTree.fromstring(content)
    except ElementTree.ParseError:
        # wevtutil /f:xml can emit adjacent <Event> documents with no root.
        # Add one synthetic root and let ElementTree parse the complete stream.
        if content.startswith("<?xml"):
            declaration_end = content.find("?>")
            if declaration_end == -1:
                raise WindowsEventLogError("Malformed XML returned by wevtutil: incomplete XML declaration")
            content = content[declaration_end + 2 :]
        try:
            root = ElementTree.fromstring(f"<SiberAIEvents>{content}</SiberAIEvents>")
        except ElementTree.ParseError as error:
            raise WindowsEventLogError(f"Malformed XML returned by wevtutil: {error}") from error

    events = [root] if root.tag == _EVENT_TAG else list(root.iter(_EVENT_TAG))
    return [ElementTree.tostring(event, encoding="unicode") for event in events]


def supported_event_query(after_record_id: int | None = None) -> str:
    """The event log query for every event the engine reads, optionally after a record number."""

    after = "" if after_record_id is None else f" and (EventRecordID>{after_record_id})"
    ids = " or ".join(f"EventID={item}" for item in SUPPORTED_EVENT_IDS if item != PROCESS_ACCESS_ID)
    lsass = " or ".join(f"Data[@Name='TargetImage']='{path}'" for path in _LSASS_PATHS)
    return (
        f"*[System[({ids}){after}] or "
        f"(System[(EventID={PROCESS_ACCESS_ID}){after}] and EventData[{lsass}])]"
    )


def _validate_collection(limit: int) -> None:
    if os.name != "nt":
        raise WindowsEventLogError("Windows Event Log collection is supported only on Windows")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > MAX_EVENTS:
        raise ValueError(f"limit must be an integer between 1 and {MAX_EVENTS}")


def _run_query(query: str, limit: int, *, newest_first: bool) -> list[str]:
    _validate_collection(limit)

    command = [
        "wevtutil",
        "qe",
        SYSMON_CHANNEL,
        f"/q:{query}",
        f"/c:{limit}",
        f"/rd:{str(newest_first).lower()}",
        "/f:xml",
    ]
    try:
        result = subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
        )
    except FileNotFoundError as error:
        raise WindowsEventLogError("wevtutil was not found on this system") from error
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or error.stdout or "unknown error").strip()
        raise WindowsEventLogError(f"wevtutil query failed: {detail}") from error

    return split_event_xml(result.stdout)


def collect_recent_sysmon_process_events(limit: int = 10) -> list[str]:
    """Read a bounded set of recent Sysmon Event ID 1 records via wevtutil."""

    return _run_query("*[System[(EventID=1)]]", limit, newest_first=True)


def collect_recent_sysmon_events(limit: int = 10) -> list[str]:
    """Read recent supported Sysmon records from their shared channel."""

    return _run_query(supported_event_query(), limit, newest_first=True)


def read_log_range() -> tuple[int, int] | None:
    """The record numbers of the oldest and newest event in the log, of any kind. None for an empty log."""

    ends = [_run_query("*", 1, newest_first=newest_first) for newest_first in (False, True)]
    if not all(ends):
        return None
    oldest, newest = (int(ElementTree.fromstring(end[0]).findtext(f".//{{{EVENT_NAMESPACE}}}EventRecordID", "")) for end in ends)
    return oldest, newest


def collect_sysmon_process_events_after(
    record_id: int,
    limit: int = 50,
) -> list[str]:
    """Read a bounded oldest-first batch newer than an EventRecordID."""

    if isinstance(record_id, bool) or not isinstance(record_id, int) or record_id < 0:
        raise ValueError("record_id must be a non-negative integer")
    query = f"*[System[(EventID=1) and (EventRecordID>{record_id})]]"
    return _run_query(query, limit, newest_first=False)


def collect_sysmon_events_after(record_id: int, limit: int = 50) -> list[str]:
    """Read a bounded oldest-first batch of supported records after a checkpoint."""

    if isinstance(record_id, bool) or not isinstance(record_id, int) or record_id < 0:
        raise ValueError("record_id must be a non-negative integer")
    return _run_query(supported_event_query(record_id), limit, newest_first=False)
