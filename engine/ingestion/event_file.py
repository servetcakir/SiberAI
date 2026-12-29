"""Read Sysmon events from a Windows .evtx log or an exported XML file."""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from engine.ingestion.sysmon import normalize_sysmon_event
from engine.ingestion.sysmon_xml import EVENT_NAMESPACE, UnsupportedEventError, parse_sysmon_xml
from engine.models.event import SecurityEvent


MAX_FILE_BYTES = 20 * 1024 * 1024
# Windows keeps up to 64 MB of Sysmon events unless someone changes it.
MAX_EVTX_BYTES = 80 * 1024 * 1024
MAX_FILE_EVENTS = 10_000
_EVENT_START = re.compile(r"<Event(?=[\s>])")
_EVENT_END = "</Event>"
_EVTX_START = b"ElfFile\x00"


class EventFileError(ValueError):
    """Raised when a file cannot be analyzed. The code says why."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(slots=True)
class EventFile:
    # In the order the events happened, each with its Windows record number.
    events: list[tuple[SecurityEvent, int | None]] = field(default_factory=list)
    damaged: int = 0
    unsupported: int = 0
    # True when a full log had older events that were not read.
    older_not_read: bool = False


def read_event_file(data: bytes) -> EventFile:
    """Read every supported event. Damaged events and other event types are counted and skipped."""

    is_evtx = data.startswith(_EVTX_START)
    limit = MAX_EVTX_BYTES if is_evtx else MAX_FILE_BYTES
    if len(data) > limit:
        raise EventFileError("too_large", f"The file is larger than {limit // 1024 // 1024} MB.")

    result = EventFile()
    seen: set[tuple[str, str | None, str]] = set()
    used_ids: set[str] = set()
    for xml in _evtx_documents(data) if is_evtx else _event_documents(_decode(data)):
        if xml is None:
            result.unsupported += 1
            continue
        try:
            parsed = parse_sysmon_xml(xml) if xml else None
            event = normalize_sysmon_event(parsed) if parsed else None
        except UnsupportedEventError:
            result.unsupported += 1
            continue
        except ValueError:
            event = None
        if event is None or parsed is None:
            result.damaged += 1
            continue

        key = (event.event_id, event.host, event.timestamp.isoformat())
        if key in seen:
            continue
        seen.add(key)
        # Record numbers repeat across computers, and after a log is cleared.
        original, number = event.event_id, 1
        while event.event_id in used_ids:
            number += 1
            event.event_id = f"{original}#{number}"
        used_ids.add(event.event_id)

        if len(result.events) == MAX_FILE_EVENTS:
            if is_evtx:
                result.older_not_read = True
                break
            raise EventFileError("too_many_events", f"The file has more than {MAX_FILE_EVENTS:,} events.")
        record = str(parsed["_System"].get("RecordID") or "")
        result.events.append((event, int(record) if record.isdecimal() else None))

    if not result.events:
        raise EventFileError("no_events", "No Sysmon events were found in this file.")
    result.events.sort(key=lambda item: (item[0].timestamp, item[1] or 0))
    return result


def _evtx_documents(data: bytes) -> Iterator[str | None]:
    # Imported here so that XML files do not need python-evtx.
    from engine.ingestion.evtx_file import read_evtx_events

    return read_evtx_events(data)


def _decode(data: bytes) -> str:
    """PowerShell saves UTF-16 and most other tools save UTF-8."""

    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    elif data[1:2] == b"\x00":
        encoding = "utf-16-le"
    elif data[:1] == b"\x00":
        encoding = "utf-16-be"
    else:
        encoding = "utf-8-sig"
    return data.decode(encoding, errors="replace")


def _event_documents(text: str) -> Iterator[str]:
    """Cut out each <Event>, so one damaged event does not hide the rest. A cut-off event is empty."""

    start = _EVENT_START.search(text)
    while start:
        following = _EVENT_START.search(text, start.end())
        end = text.find(_EVENT_END, start.end(), following.start() if following else len(text))
        if end == -1:
            yield ""
        else:
            xml = text[start.start():end + len(_EVENT_END)]
            # Some tools name the namespace once, on the surrounding element.
            if "xmlns" not in xml[:xml.find(">")]:
                xml = f'<Event xmlns="{EVENT_NAMESPACE}"{xml[len("<Event"):]}'
            yield xml
        start = following
