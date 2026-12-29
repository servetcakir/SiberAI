"""Build API responses from storage. The bundled demo snapshot uses the same code."""

from engine.analysis.process_tree import build_process_tree
from engine.api.schemas import (
    DetectionResponse,
    EventDetailResponse,
    EventResponse,
    IncidentDetailResponse,
    IncidentResponse,
    ProcessNodeResponse,
    SummaryResponse,
)
from engine.models.incident import Incident
from engine.storage.sqlite import SQLiteStorage


def event_detail(storage: SQLiteStorage, event_id: str) -> EventDetailResponse | None:
    event = storage.get_event(event_id)
    if event is None:
        return None
    return EventDetailResponse(
        **EventResponse.model_validate(event).model_dump(),
        raw=event.raw,
        detections=[DetectionResponse.model_validate(item) for item in storage.detections_for_event(event_id)],
    )


def incident_summary(storage: SQLiteStorage, incident: Incident) -> IncidentResponse:
    analysis = storage.get_analysis(incident.incident_id)
    return IncidentResponse(
        incident_id=incident.incident_id,
        title=incident.title,
        status=incident.status,
        severity=incident.severity,
        risk_score=incident.risk_score,
        host=incident.host,
        process_guid=incident.process_guid,
        primary_event_id=incident.primary_event_id,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        event_count=len(incident.event_ids),
        detection_count=len(incident.detection_ids),
        rule_titles=storage.incident_rule_titles(incident.incident_id),
        verdict=analysis.verdict if analysis else None,
    )


def incident_detail(storage: SQLiteStorage, incident_id: str) -> IncidentDetailResponse | None:
    detail = storage.get_incident_detail(incident_id)
    if detail is None:
        return None
    return IncidentDetailResponse(
        **incident_summary(storage, detail.incident).model_dump(),
        events=[EventResponse.model_validate(item) for item in detail.events],
        detections=[DetectionResponse.model_validate(item) for item in detail.detections],
        process_tree=[
            ProcessNodeResponse.model_validate(item)
            for item in build_process_tree(detail.events, detail.detections)
        ],
    )


def summary(storage: SQLiteStorage) -> SummaryResponse:
    return SummaryResponse.model_validate(storage.summary())
