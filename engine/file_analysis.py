"""Analyze one exported file in memory. The website runs this in the visitor's browser.

It needs only the Python standard library, and python-evtx for .evtx files. Nothing is saved.
"""

from collections.abc import Callable
from dataclasses import fields, is_dataclass
from datetime import datetime
from enum import Enum
from typing import Any

from engine.analysis.decision_engine import analyze_incident
from engine.analysis.process_tree import build_process_tree
from engine.correlation.engine import correlate
from engine.detection.engine import detect
from engine.ingestion.event_file import read_event_file
from engine.storage.sqlite import SQLiteStorage


MAX_INCIDENTS = 100
_PROGRESS_STEP = 100
# Saved with every event, but not part of the API's event format.
_EVENT_ONLY_STORED = ("raw", "created_at")


def analyze_file(data: bytes, on_progress: Callable[[int, int], object] | None = None) -> dict[str, Any]:
    """Return incidents in the same format as the API. Raises EventFileError for an unusable file."""

    file = read_event_file(data)
    total = len(file.events)
    with SQLiteStorage(":memory:") as storage:
        for number, (event, record_id) in enumerate(file.events):
            if on_progress and number % _PROGRESS_STEP == 0:
                on_progress(number, total)
            storage.store_event(event, record_id)
            detections = detect(event)
            for detection in detections:
                storage.store_detection(detection)
            correlate(event, detections, storage)
        if on_progress:
            on_progress(total, total)

        return {
            # Counts every incident, also those past the limit below.
            "summary": _plain(storage.summary()),
            "first_event_at": _plain(file.events[0][0].timestamp),
            "damaged": file.damaged,
            "unsupported": file.unsupported,
            "older_not_read": file.older_not_read,
            "incidents": [
                _incident(storage, item.incident_id) for item in storage.highest_risk_incidents(MAX_INCIDENTS)
            ],
        }


def _incident(storage: SQLiteStorage, incident_id: str) -> dict[str, Any]:
    detail = storage.get_incident_detail(incident_id)
    if detail is None:
        raise RuntimeError("correlated incident detail could not be loaded")
    analysis = analyze_incident(detail.incident, detail.events, detail.detections)
    incident = _plain(detail.incident)
    return {
        "detail": incident | {
            "event_count": len(incident.pop("event_ids")),
            "detection_count": len(incident.pop("detection_ids")),
            "rule_titles": storage.incident_rule_titles(incident_id),
            "verdict": analysis.verdict.value,
            "events": [_event(item) for item in detail.events],
            "detections": _plain(detail.detections),
            "process_tree": [
                _plain(node) | {
                    "connections": [_event(item) for item in node.connections],
                    "activity": [_event(item) for item in node.activity],
                }
                for node in build_process_tree(detail.events, detail.detections)
            ],
        },
        "analysis": _plain(analysis),
    }


def _event(event: Any) -> dict[str, Any]:
    return {name: value for name, value in _plain(event).items() if name not in _EVENT_ONLY_STORED}


def _plain(value: Any) -> Any:
    """Turn engine objects into JSON values, written the way the API writes them."""

    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat().replace("+00:00", "Z")
    if is_dataclass(value):
        return {item.name: _plain(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, dict):
        return {_plain(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value
