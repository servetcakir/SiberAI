import logging
import os
from collections.abc import Iterator

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from engine.api import responses
from engine.api.schemas import (
    DetectionResponse,
    EventDetailResponse,
    EventResponse,
    HealthResponse,
    IncidentDetailResponse,
    IncidentResponse,
    IncidentAnalysisResponse,
    IncidentStatusUpdate,
    SummaryResponse,
)
from engine.storage.sqlite import SQLiteStorage, StorageError


logger = logging.getLogger(__name__)
DEFAULT_DATABASE = "data/siberai.db"


def _database_path() -> str:
    return os.environ.get("SIBERAI_DATABASE", DEFAULT_DATABASE)


def get_storage() -> Iterator[SQLiteStorage]:
    with SQLiteStorage(_database_path()) as storage:
        yield storage


def create_app() -> FastAPI:
    application = FastAPI(title="SiberAI Engine API", version="0.8.0")
    application.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:3000"],
        allow_credentials=False,
        allow_methods=["GET"],
        allow_headers=["Accept", "Content-Type"],
    )
    # The API has no sign-in. A website can point its own name at this computer to get past the browser's
    # rules, so only requests made to a local name are answered.
    application.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"], www_redirect=False)

    @application.exception_handler(StorageError)
    async def storage_error_handler(request: Request, error: StorageError) -> JSONResponse:
        logger.error("Storage operation failed for API route %s", request.url.path)
        return JSONResponse(status_code=503, content={"detail": "Database unavailable"})

    @application.get("/api/health", response_model=HealthResponse)
    def health(storage: SQLiteStorage = Depends(get_storage)) -> HealthResponse:
        storage.recent_events(1)
        return HealthResponse(status="ok", service="siberai-engine", database="available")

    @application.get("/api/summary", response_model=SummaryResponse)
    def summary(storage: SQLiteStorage = Depends(get_storage)) -> SummaryResponse:
        return responses.summary(storage)

    @application.get("/api/events", response_model=list[EventResponse])
    def events(
        limit: int = Query(default=50, ge=1, le=200),
        storage: SQLiteStorage = Depends(get_storage),
    ) -> list[EventResponse]:
        return [EventResponse.model_validate(event) for event in storage.recent_events(limit)]

    @application.get("/api/events/{event_id}", response_model=EventDetailResponse)
    def event_detail(
        event_id: str,
        storage: SQLiteStorage = Depends(get_storage),
    ) -> EventDetailResponse:
        event = responses.event_detail(storage, event_id)
        if event is None:
            raise HTTPException(status_code=404, detail="Security event not found")
        return event

    @application.get("/api/detections", response_model=list[DetectionResponse])
    def detections(
        limit: int = Query(default=50, ge=1, le=200),
        storage: SQLiteStorage = Depends(get_storage),
    ) -> list[DetectionResponse]:
        return [DetectionResponse.model_validate(item) for item in storage.recent_detections(limit)]

    @application.get("/api/detections/{detection_id}", response_model=DetectionResponse)
    def detection_detail(
        detection_id: str,
        storage: SQLiteStorage = Depends(get_storage),
    ) -> DetectionResponse:
        detection = storage.get_detection(detection_id)
        if detection is None:
            raise HTTPException(status_code=404, detail="Detection not found")
        return DetectionResponse.model_validate(detection)

    @application.get("/api/incidents", response_model=list[IncidentResponse])
    def incidents(
        limit: int = Query(default=50, ge=1, le=200),
        storage: SQLiteStorage = Depends(get_storage),
    ) -> list[IncidentResponse]:
        return [responses.incident_summary(storage, item) for item in storage.recent_incidents(limit)]

    @application.get("/api/incidents/{incident_id}", response_model=IncidentDetailResponse)
    def incident_detail(
        incident_id: str,
        storage: SQLiteStorage = Depends(get_storage),
    ) -> IncidentDetailResponse:
        incident = responses.incident_detail(storage, incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return incident

    # Browsers ask before another website may send PATCH, and the CORS rules above only allow GET.
    @application.patch("/api/incidents/{incident_id}", response_model=IncidentResponse)
    def update_incident_status(
        incident_id: str,
        update: IncidentStatusUpdate,
        storage: SQLiteStorage = Depends(get_storage),
    ) -> IncidentResponse:
        incident = storage.get_incident(incident_id) if storage.set_incident_status(incident_id, update.status) else None
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return responses.incident_summary(storage, incident)

    @application.get(
        "/api/incidents/{incident_id}/analysis",
        response_model=IncidentAnalysisResponse,
    )
    def incident_analysis(
        incident_id: str,
        storage: SQLiteStorage = Depends(get_storage),
    ) -> IncidentAnalysisResponse:
        if storage.get_incident(incident_id) is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        analysis = storage.get_analysis(incident_id)
        if analysis is None:
            raise HTTPException(status_code=404, detail="Incident analysis not found")
        return IncidentAnalysisResponse.model_validate(analysis)

    return application


app = create_app()
