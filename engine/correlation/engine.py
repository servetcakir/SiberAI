from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone

from engine.models.detection import Detection, Severity
from engine.models.event import PROCESS_CREATION, ROUTINE_CATEGORIES, SecurityEvent
from engine.models.incident import Incident, IncidentStatus
from engine.storage.sqlite import EventLink, SQLiteStorage


CORRELATION_WINDOW_SECONDS = 15 * 60
MAX_ANCESTORS = 16
# One program can write thousands of files. Keep enough for context, and always keep detected events.
MAX_ROUTINE_EVENTS = 50
# Windows programs that start almost everything. Sharing one of these as a
# parent says nothing about whether two processes are related.
LAUNCHERS = frozenset({
    "explorer.exe", "services.exe", "svchost.exe", "winlogon.exe", "wininit.exe", "userinit.exe",
    "smss.exe", "csrss.exe", "lsass.exe", "sihost.exe", "taskhostw.exe", "taskeng.exe",
    "runtimebroker.exe", "wmiprvse.exe", "system",
})
INCIDENT_SEVERITIES = {Severity.HIGH, Severity.CRITICAL}
_SEVERITY_RANK = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(slots=True)
class CorrelationResult:
    incident: Incident | None
    created: bool = False
    event_attached: bool = False


def correlate(
    event: SecurityEvent,
    detections: list[Detection],
    storage: SQLiteStorage,
) -> CorrelationResult:
    """Add an event to the incident of its process tree, or open one for a serious detection.

    An event joins an open incident when it comes from:
    - a process already in the incident (for files, registry values and DNS
      queries, only when that process is suspicious)
    - a child of a process that was detected, or of that child, and so on
    - a detected process that shares an ancestor with the incident
    """

    ancestors = _ancestors(event, storage)
    incident = _find_incident(event, bool(detections), ancestors, storage)

    qualifying = [item for item in detections if item.severity in INCIDENT_SEVERITIES]
    created = False
    if incident is None and qualifying:
        strongest = _strongest(qualifying)
        now = datetime.now(timezone.utc)
        incident = Incident(
            incident_id=f"INC:{event.event_id}",
            title=strongest.title,
            status=IncidentStatus.OPEN,
            severity=strongest.severity,
            risk_score=strongest.risk_score,
            created_at=now,
            updated_at=now,
            host=event.host,
            process_guid=event.process_guid,
            primary_event_id=event.event_id,
        )
        created = storage.store_incident(incident)

    if incident is None:
        return CorrelationResult(None)

    event_attached = _attach(incident.incident_id, event.event_id, storage)
    if detections:
        for ancestor in ancestors:
            _attach(incident.incident_id, ancestor.event_id, storage)
    if created:
        _attach_earlier_activity(incident.incident_id, event, ancestors, storage)

    if not detections:
        # Without a new detection only the time changes, and reading a large incident again is slow.
        storage.update_incident(
            incident.incident_id, title=incident.title, severity=incident.severity,
            risk_score=incident.risk_score, updated_at=datetime.now(timezone.utc),
        )
        return CorrelationResult(storage.get_incident(incident.incident_id), event_attached=event_attached)

    detail = storage.get_incident_detail(incident.incident_id)
    if detail is None:
        return CorrelationResult(None)
    if detail.detections:
        strongest_stored = max(
            detail.detections,
            key=lambda item: (_SEVERITY_RANK[item.severity], item.risk_score, item.detection_id),
        )
        storage.update_incident(
            incident.incident_id,
            title=strongest_stored.title,
            severity=strongest_stored.severity,
            risk_score=max(item.risk_score for item in detail.detections),
            updated_at=datetime.now(timezone.utc),
        )
    return CorrelationResult(
        storage.get_incident(incident.incident_id), created=created, event_attached=event_attached
    )


def _attach(incident_id: str, event_id: str, storage: SQLiteStorage) -> bool:
    attached = storage.attach_incident_event(incident_id, event_id)
    for detection in storage.detections_for_event(event_id):
        storage.attach_incident_detection(incident_id, detection.detection_id)
    return attached


def _ancestors(event: SecurityEvent, storage: SQLiteStorage) -> list[EventLink]:
    """Recorded parents of a process, nearest first, up to a program that starts everything.

    For something a process did, the start of that process comes first.
    """

    found: list[EventLink] = []
    seen = {event.process_guid}
    if event.category != PROCESS_CREATION:
        own = storage.process_creation(event.process_guid, event.host) if event.process_guid else None
        if own is None or _is_launcher(own.process):
            return []
        found.append(own)
        seen.add(own.process_guid)
        guid, name = own.parent_process_guid, own.parent_process
    else:
        guid, name = event.parent_process_guid, event.parent_process
    while guid and guid not in seen and not _is_launcher(name) and len(found) < MAX_ANCESTORS:
        seen.add(guid)
        parent = storage.process_creation(guid, event.host)
        if parent is None or _is_launcher(parent.process):
            break
        found.append(parent)
        guid, name = parent.parent_process_guid, parent.parent_process
    return found


def _is_launcher(process: str | None) -> bool:
    return (process or "").casefold() in LAUNCHERS


def _shared_parents(links: Iterable[SecurityEvent | EventLink]) -> set[str]:
    """Parent processes that connect siblings, including parents that were not recorded."""

    return {
        link.parent_process_guid for link in links
        if link.parent_process_guid and not _is_launcher(link.parent_process)
    }


def _find_incident(
    event: SecurityEvent, detected: bool, ancestors: list[EventLink], storage: SQLiteStorage,
) -> Incident | None:
    if not event.process_guid:
        return None
    lineage = {item.process_guid for item in ancestors} | _shared_parents([event, *ancestors])
    for incident in storage.open_incidents_near(event.host, event.timestamp, CORRELATION_WINDOW_SECONDS):
        links = storage.incident_links(incident.incident_id)
        members = {link.process_guid for link in links if link.process_guid}
        suspicious = _suspicious_processes(links)
        if event.process_guid in suspicious or event.parent_process_guid in suspicious:
            return incident if detected or _has_room(event, links) else None
        if event.process_guid in members and (
            detected or not (event.category in ROUTINE_CATEGORIES or _is_launcher(event.process))
        ):
            return incident
        if detected and lineage & (members | _shared_parents(links)):
            return incident
    return None


def _has_room(event: SecurityEvent | EventLink, links: Iterable[EventLink]) -> bool:
    if event.category not in ROUTINE_CATEGORIES:
        return True
    same = sum(
        not link.detected and link.category == event.category and link.process_guid == event.process_guid
        for link in links
    )
    return same < MAX_ROUTINE_EVENTS


def _spreads(link: EventLink) -> bool:
    """Whether a detection makes the programs started by this process suspicious too.

    When explorer.exe writes one bad registry value, the programs it starts are still unrelated.
    """

    return bool(link.detected and link.process_guid) and (
        link.category == PROCESS_CREATION or not _is_launcher(link.process)
    )


def _suspicious_processes(links: list[EventLink]) -> set[str]:
    """Detected processes and everything they started."""

    suspicious = {link.process_guid for link in links if _spreads(link)}
    growing = True
    while growing:
        children = {
            link.process_guid for link in links
            if link.process_guid and link.parent_process_guid in suspicious
        }
        growing = not children <= suspicious
        suspicious |= children
    return suspicious


def _attach_earlier_activity(
    incident_id: str, event: SecurityEvent, ancestors: list[EventLink], storage: SQLiteStorage,
) -> None:
    """Add what was already saved: the process's own events, its children, and detected siblings."""

    def near(guid: str) -> list[EventLink]:
        return storage.links_for_process(guid, event.host, event.timestamp, CORRELATION_WINDOW_SECONDS)

    starts_chain = event.category == PROCESS_CREATION or not _is_launcher(event.process)
    pending = [event.process_guid] if event.process_guid and starts_chain else []
    for guid in {item.process_guid for item in ancestors} | _shared_parents([event, *ancestors]):
        for link in near(guid):
            if link.detected or (link.process_guid == guid and link.category not in ROUTINE_CATEGORIES):
                _attach(incident_id, link.event_id, storage)
            if _spreads(link):
                pending.append(link.process_guid)

    visited: set[str] = set()
    while pending:
        guid = pending.pop()
        if guid in visited:
            continue
        visited.add(guid)
        kept: list[EventLink] = []
        for link in near(guid):
            if link.detected or _has_room(link, kept):
                kept.append(link)
                _attach(incident_id, link.event_id, storage)
            if link.process_guid:
                pending.append(link.process_guid)


def _strongest(detections: list[Detection]) -> Detection:
    return max(
        detections,
        key=lambda item: (_SEVERITY_RANK[item.severity], item.risk_score, item.detection_id),
    )
