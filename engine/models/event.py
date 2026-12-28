from dataclasses import dataclass
from datetime import datetime
from typing import Any


PROCESS_CREATION = "process_creation"
NETWORK_CONNECTION = "network_connection"
FILE_CREATION = "file_creation"
REGISTRY_CHANGE = "registry_change"
DNS_QUERY = "dns_query"
REMOTE_THREAD = "remote_thread"
PROCESS_ACCESS = "process_access"

# Programs do these all the time, so one alone says little about the program.
ROUTINE_CATEGORIES = frozenset({FILE_CREATION, REGISTRY_CHANGE, DNS_QUERY, REMOTE_THREAD, PROCESS_ACCESS})


@dataclass(slots=True)
class SecurityEvent:
    """A normalized security event accepted by the detection engine."""

    event_id: str
    timestamp: datetime
    source_type: str
    category: str
    host: str | None = None
    user: str | None = None
    process: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    process_guid: str | None = None
    process_id: int | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    initiated: bool | None = None
    source_hostname: str | None = None
    destination_hostname: str | None = None
    parent_process_guid: str | None = None
    original_file_name: str | None = None
    file_path: str | None = None
    registry_key: str | None = None
    registry_value: str | None = None
    dns_query: str | None = None
    dns_answer: str | None = None
    target_process: str | None = None
    # Where a remote thread starts, such as "KERNEL32.DLL!LoadLibraryA".
    thread_start: str | None = None
    access_rights: str | None = None
    raw: dict[str, Any] | None = None
