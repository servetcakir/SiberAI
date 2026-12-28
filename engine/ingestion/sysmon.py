from datetime import datetime, timezone
from pathlib import PureWindowsPath
from typing import Any

from engine.ingestion.sysmon_xml import UnsupportedEventError
from engine.models.event import (
    DNS_QUERY,
    FILE_CREATION,
    NETWORK_CONNECTION,
    PROCESS_ACCESS,
    PROCESS_CREATION,
    REGISTRY_CHANGE,
    REMOTE_THREAD,
    SecurityEvent,
)


_EMPTY_GUID = "{00000000-0000-0000-0000-000000000000}"
_UNKNOWN_PROCESS = "<unknown process>"
_READ_MEMORY = 0x10


def _required_text(data: dict[str, Any], field: str) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Sysmon process-create field {field!r} is required")
    return value.strip()


def _optional_text(data: dict[str, Any], field: str) -> str | None:
    value = data.get(field)
    if value is None or value == "":
        return None
    return str(value)


def known_text(data: dict[str, Any], field: str) -> str | None:
    """Return a value, treating the markers Sysmon writes for "unknown" as missing."""

    value = (_optional_text(data, field) or "").strip()
    return None if value in {"", "-", "?", _EMPTY_GUID} else value


def _optional_int(data: dict[str, Any], field: str) -> int | None:
    value = _optional_text(data, field)
    if value is None:
        return None
    try:
        parsed = int(value)
    except ValueError as error:
        raise ValueError(f"Invalid Sysmon {field}: {value!r}") from error
    if parsed < 0:
        raise ValueError(f"Invalid Sysmon {field}: {value!r}")
    return parsed


def _optional_bool(data: dict[str, Any], field: str) -> bool | None:
    value = _optional_text(data, field)
    if value is None:
        return None
    normalized = value.casefold()
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    raise ValueError(f"Invalid Sysmon {field}: {value!r}")


def _optional_port(data: dict[str, Any], field: str) -> int | None:
    port = _optional_int(data, field)
    if port is not None and port > 65535:
        raise ValueError(f"Invalid Sysmon {field}: {port!r}")
    return port


def _parse_utc_timestamp(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith(("Z", "z")):
        normalized = f"{normalized[:-1]}+00:00"

    try:
        timestamp = datetime.fromisoformat(normalized)
    except ValueError as error:
        raise ValueError(f"Invalid Sysmon UtcTime: {value!r}") from error

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    else:
        timestamp = timestamp.astimezone(timezone.utc)

    return timestamp


def _windows_process_name(path: str | None) -> str | None:
    if path is None:
        return None
    return PureWindowsPath(path).name or None


def normalize_process_create(data: dict[str, Any]) -> SecurityEvent:
    """Normalize parsed Sysmon Event ID 1 fields into a SecurityEvent."""

    utc_time = _required_text(data, "UtcTime")
    process_guid = _required_text(data, "ProcessGuid")
    image = _optional_text(data, "Image")
    parent_image = _optional_text(data, "ParentImage")

    return SecurityEvent(
        event_id=process_guid,
        timestamp=_parse_utc_timestamp(utc_time),
        source_type="sysmon",
        category=PROCESS_CREATION,
        host=_optional_text(data, "Computer"),
        user=_optional_text(data, "User"),
        process=_windows_process_name(image),
        parent_process=_windows_process_name(parent_image),
        command_line=_optional_text(data, "CommandLine"),
        process_guid=process_guid,
        parent_process_guid=known_text(data, "ParentProcessGuid"),
        original_file_name=known_text(data, "OriginalFileName"),
        process_id=_optional_int(data, "ProcessId"),
        raw=dict(data),
    )


def _process_activity(data: dict[str, Any], category: str, **fields: Any) -> SecurityEvent:
    """Build an event for something a running process did."""

    utc_time = _required_text(data, "UtcTime")
    record_id = _system_value(data, "RecordID")
    channel = _system_value(data, "Channel")
    if record_id is None or channel is None:
        raise ValueError(f"Sysmon {category.replace('_', ' ')} requires System Channel and EventRecordID")
    _optional_int({"RecordID": record_id}, "RecordID")
    return SecurityEvent(
        # EventRecordID is unique and monotonic within this fixed Sysmon channel.
        event_id=f"sysmon:operational:{record_id}",
        timestamp=_parse_utc_timestamp(utc_time),
        source_type="sysmon",
        category=category,
        host=_optional_text(data, "Computer"),
        user=_optional_text(data, "User"),
        process=_windows_process_name(known_text(data, "Image")),
        process_guid=known_text(data, "ProcessGuid"),
        process_id=_optional_int(data, "ProcessId"),
        raw=dict(data),
        **fields,
    )


def normalize_network_connection(data: dict[str, Any]) -> SecurityEvent:
    """Normalize parsed Sysmon Event ID 3 fields into a SecurityEvent."""

    protocol = _optional_text(data, "Protocol")
    return _process_activity(
        data, NETWORK_CONNECTION,
        source_ip=_optional_text(data, "SourceIp"),
        destination_ip=_optional_text(data, "DestinationIp"),
        source_port=_optional_port(data, "SourcePort"),
        destination_port=_optional_port(data, "DestinationPort"),
        protocol=protocol.casefold() if protocol else None,
        initiated=_optional_bool(data, "Initiated"),
        source_hostname=_optional_text(data, "SourceHostname"),
        destination_hostname=_optional_text(data, "DestinationHostname"),
    )


def normalize_file_creation(data: dict[str, Any]) -> SecurityEvent:
    """Normalize parsed Sysmon Event ID 11 fields into a SecurityEvent."""

    return _process_activity(data, FILE_CREATION, file_path=known_text(data, "TargetFilename"))


def normalize_registry_change(data: dict[str, Any]) -> SecurityEvent:
    """Normalize parsed Sysmon Event ID 13 fields into a SecurityEvent."""

    return _process_activity(
        data, REGISTRY_CHANGE,
        registry_key=known_text(data, "TargetObject"), registry_value=_optional_text(data, "Details"),
    )


def normalize_dns_query(data: dict[str, Any]) -> SecurityEvent:
    """Normalize parsed Sysmon Event ID 22 fields into a SecurityEvent."""

    return _process_activity(
        data, DNS_QUERY,
        dns_query=known_text(data, "QueryName"), dns_answer=known_text(data, "QueryResults"),
    )


def _as_source(data: dict[str, Any], category: str, **fields: Any) -> SecurityEvent:
    """Build an event in which one process acts on another. The acting process is the event's process."""

    source = {name: data[f"Source{name}"] for name in ("Image", "ProcessId", "User") if f"Source{name}" in data}
    # Sysmon spells this field differently in events 8 and 10.
    source["ProcessGuid"] = data.get("SourceProcessGuid") or data.get("SourceProcessGUID")
    target = known_text(data, "TargetImage")
    event = _process_activity(
        {**data, **source}, category,
        target_process=None if target == _UNKNOWN_PROCESS else _windows_process_name(target), **fields,
    )
    event.raw = dict(data)
    return event


def normalize_remote_thread(data: dict[str, Any]) -> SecurityEvent:
    """Normalize parsed Sysmon Event ID 8 fields into a SecurityEvent."""

    module, function = _windows_process_name(known_text(data, "StartModule")), known_text(data, "StartFunction")
    return _as_source(data, REMOTE_THREAD, thread_start="!".join(filter(None, (module, function))) or None)


def normalize_process_access(data: dict[str, Any]) -> SecurityEvent:
    """Normalize parsed Sysmon Event ID 10 fields into a SecurityEvent.

    Windows programs open each other all the time. Only access that can read the memory of LSASS,
    which holds passwords, is kept.
    """

    rights = known_text(data, "GrantedAccess")
    try:
        can_read = bool(int(rights or "0", 16) & _READ_MEMORY)
    except ValueError as error:
        raise ValueError(f"Invalid Sysmon GrantedAccess: {rights!r}") from error
    if not can_read or (_windows_process_name(known_text(data, "TargetImage")) or "").casefold() != "lsass.exe":
        raise UnsupportedEventError("Only process access that can read LSASS memory is used")
    return _as_source(data, PROCESS_ACCESS, access_rights=rights)


_NORMALIZERS = {
    "1": normalize_process_create,
    "3": normalize_network_connection,
    "8": normalize_remote_thread,
    "10": normalize_process_access,
    "11": normalize_file_creation,
    "13": normalize_registry_change,
    "22": normalize_dns_query,
}


def normalize_sysmon_event(data: dict[str, Any]) -> SecurityEvent:
    system = data.get("_System")
    event_id = system.get("EventID") if isinstance(system, dict) else None
    normalizer = _NORMALIZERS.get(event_id)
    if normalizer is None:
        raise ValueError(f"Unsupported Sysmon Event ID: {event_id!r}")
    return normalizer(data)


def _system_value(data: dict[str, Any], field: str) -> str | None:
    system = data.get("_System")
    value = system.get(field) if isinstance(system, dict) else None
    return str(value) if value is not None and str(value) else None
