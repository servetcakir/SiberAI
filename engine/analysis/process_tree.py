from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

from engine.models.event import NETWORK_CONNECTION, PROCESS_CREATION
from engine.storage.sqlite import StoredDetection, StoredEvent

_PROCESS_START = {PROCESS_CREATION, "process_execution"}


@dataclass(slots=True)
class ProcessNode:
    """One process in an incident. Nodes are listed parent first, with their depth in the tree."""

    process_guid: str
    depth: int
    process: str | None
    in_incident: bool
    event_id: str | None = None
    timestamp: datetime | None = None
    command_line: str | None = None
    detections: list[StoredDetection] = field(default_factory=list)
    connections: list[StoredEvent] = field(default_factory=list)
    activity: list[StoredEvent] = field(default_factory=list)


def build_process_tree(
    events: Sequence[StoredEvent], detections: Sequence[StoredDetection],
) -> list[ProcessNode]:
    """Arrange an incident's processes as a flat, ordered tree.

    A parent that is not part of the incident still appears, marked with in_incident=False.
    """

    nodes: dict[str, ProcessNode] = {}
    parents: dict[str, str | None] = {}
    ordered = sorted(events, key=lambda item: (item.timestamp, item.event_id))
    for event in ordered:
        if event.category not in _PROCESS_START:
            continue
        guid = event.process_guid or event.event_id
        if guid in nodes:
            continue
        nodes[guid] = ProcessNode(
            process_guid=guid, depth=0, process=event.process, in_incident=True, event_id=event.event_id,
            timestamp=event.timestamp, command_line=event.command_line,
        )
        parents[guid] = event.parent_process_guid
    for event in ordered:
        parent = event.parent_process_guid
        if event.category in _PROCESS_START and parent and parent not in nodes:
            nodes[parent] = ProcessNode(parent, 0, event.parent_process, in_incident=False)
            parents[parent] = None

    owner = {node.event_id: node for node in nodes.values() if node.event_id}
    for event in ordered:
        if event.category in _PROCESS_START:
            continue
        guid = event.process_guid or event.event_id
        if guid not in nodes:
            nodes[guid] = ProcessNode(guid, 0, event.process, in_incident=False)
            parents[guid] = None
        node = nodes[guid]
        (node.connections if event.category == NETWORK_CONNECTION else node.activity).append(event)
        owner[event.event_id] = nodes[guid]
    for detection in sorted(detections, key=lambda item: item.detection_id):
        if detection.event_id in owner:
            owner[detection.event_id].detections.append(detection)

    children: dict[str | None, list[str]] = {}
    for guid, parent in parents.items():
        children.setdefault(parent if parent in nodes else None, []).append(guid)

    tree: list[ProcessNode] = []
    visited: set[str] = set()

    def visit(root: str) -> None:
        pending = [(root, 0)]
        while pending:
            guid, depth = pending.pop()
            if guid in visited:
                continue
            visited.add(guid)
            nodes[guid].depth = depth
            tree.append(nodes[guid])
            pending.extend((child, depth + 1) for child in reversed(children.get(guid, [])))

    for guid in children.get(None, []):
        visit(guid)
    for guid in nodes:  # Damaged data can contain a loop with no first process.
        visit(guid)
    return tree
