from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from engine.models.detection import Severity
from engine.models.incident import IncidentStatus
from engine.models.analysis import EvidenceType, ReasonCode, RecommendedAction, Verdict


class ApiModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class HealthResponse(ApiModel):
    status: str
    service: str
    database: str


class EventResponse(ApiModel):
    event_id: str
    record_id: int | None
    timestamp: datetime
    source_type: str
    category: str
    host: str | None
    user: str | None
    process: str | None
    parent_process: str | None
    command_line: str | None
    source_ip: str | None
    destination_ip: str | None
    process_guid: str | None
    process_id: int | None
    source_port: int | None
    destination_port: int | None
    protocol: str | None
    initiated: bool | None
    source_hostname: str | None
    destination_hostname: str | None
    parent_process_guid: str | None
    original_file_name: str | None
    file_path: str | None
    registry_key: str | None
    registry_value: str | None
    dns_query: str | None
    dns_answer: str | None
    target_process: str | None
    thread_start: str | None
    access_rights: str | None


class DetectionResponse(ApiModel):
    detection_id: str
    event_id: str
    rule_id: str
    title: str
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    description: str
    mitre_techniques: list[str]
    evidence: dict[str, Any]
    created_at: datetime
    event_timestamp: datetime | None
    host: str | None
    process: str | None


class EventDetailResponse(EventResponse):
    raw: dict[str, Any] | None
    detections: list[DetectionResponse]


class IncidentResponse(ApiModel):
    incident_id: str
    title: str
    status: IncidentStatus
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    host: str | None
    process_guid: str | None
    primary_event_id: str
    created_at: datetime
    updated_at: datetime
    event_count: int
    detection_count: int
    rule_titles: list[str]
    verdict: Verdict | None = None


class IncidentStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: IncidentStatus


class ProcessNodeResponse(ApiModel):
    process_guid: str
    depth: int
    process: str | None
    in_incident: bool
    event_id: str | None
    timestamp: datetime | None
    command_line: str | None
    detections: list[DetectionResponse]
    connections: list[EventResponse]
    activity: list[EventResponse]


class IncidentDetailResponse(IncidentResponse):
    events: list[EventResponse]
    detections: list[DetectionResponse]
    process_tree: list[ProcessNodeResponse]


class RuleCountResponse(ApiModel):
    rule_id: str
    title: str
    severity: Severity
    count: int


class SummaryResponse(ApiModel):
    events: int
    detections: int
    open_incidents: int
    hosts: int
    last_event_at: datetime | None
    detections_by_severity: dict[Severity, int]
    top_rules: list[RuleCountResponse]


class AnalysisEvidenceResponse(ApiModel):
    type: EvidenceType
    event_id: str
    detection_id: str | None
    rule_id: str | None
    process_guid: str | None
    destination_ip: str | None
    destination_port: int | None


class IncidentAnalysisResponse(ApiModel):
    analysis_id: str
    incident_id: str
    verdict: Verdict
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    reason_codes: list[ReasonCode]
    contributing_detection_ids: list[str]
    mitre_techniques: list[str]
    recommended_actions: list[RecommendedAction]
    evidence: list[AnalysisEvidenceResponse]
    requires_human_review: bool
    engine_version: str
    created_at: datetime
    updated_at: datetime
