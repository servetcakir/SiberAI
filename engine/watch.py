import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from engine.detection.engine import detect
from engine.correlation.engine import CorrelationResult, correlate
from engine.analysis.decision_engine import analyze_incident
from engine.ingestion.sysmon import normalize_sysmon_event
from engine.ingestion.sysmon_xml import UnsupportedEventError, parse_sysmon_xml
from engine.ingestion.windows_event_log import (
    MAX_EVENTS,
    SYSMON_CHANNEL,
    collect_recent_sysmon_events,
    collect_sysmon_events_after,
    read_log_range,
)
from engine.models.detection import Detection
from engine.models.event import SecurityEvent
from engine.models.analysis import IncidentAnalysis
from engine.storage.sqlite import SQLiteStorage


logger = logging.getLogger(__name__)
XmlCollector = Callable[..., list[str]]
# While nothing new arrives, look this often (in polls) whether the log was cleared.
_POLLS_BETWEEN_LOG_CHECKS = 30
_LOG_REPLACED = (
    "The Sysmon log was cleared or replaced. Reading it from the start. "
    "Events removed before SiberAI read them are lost."
)


@dataclass(slots=True)
class ProcessedEvent:
    record_id: int
    event: SecurityEvent
    detections: list[Detection]
    correlation: CorrelationResult | None = None
    analysis: IncidentAnalysis | None = None


def event_record_id(data: dict[str, object]) -> int:
    """Return the numeric EventRecordID preserved by the Sysmon XML parser."""

    system = data.get("_System")
    value = system.get("RecordID") if isinstance(system, dict) else None
    try:
        record_id = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as error:
        raise ValueError(f"Invalid Sysmon EventRecordID: {value!r}") from error
    if record_id < 0:
        raise ValueError(f"Invalid Sysmon EventRecordID: {value!r}")
    return record_id


def _fingerprint(data: dict[str, object]) -> str:
    """Tells an event apart from another one that got the same record number after the log was cleared."""

    system = data.get("_System")
    event_id = system.get("EventID") if isinstance(system, dict) else None
    return f"{event_id}|{data.get('UtcTime')}|{data.get('ProcessGuid') or data.get('SourceProcessGUID')}"


class SysmonWatch:
    """Reads new Sysmon events in order. With `resume`, it also remembers its place in the database."""

    def __init__(
        self,
        *,
        recent_collector: XmlCollector = collect_recent_sysmon_events,
        newer_collector: XmlCollector = collect_sysmon_events_after,
        log_range: Callable[[], tuple[int, int] | None] = read_log_range,
        batch_size: int = 50,
        storage: SQLiteStorage | None = None,
    ) -> None:
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= MAX_EVENTS:
            raise ValueError(f"batch_size must be an integer between 1 and {MAX_EVENTS}")
        self._recent_collector = recent_collector
        self._newer_collector = newer_collector
        self.batch_size = batch_size
        self.storage = storage
        self.checkpoint: int | None = None
        self.has_more = False
        self.notices: list[str] = []
        self._log_range = log_range
        self._fingerprint: str | None = None
        self._remembers = False
        self._saved: int | None = None
        self._quiet_polls = 0

    def establish_baseline(self) -> int:
        parsed = [parse_sysmon_xml(xml) for xml in self._recent_collector(limit=1)]
        newest = max(parsed, key=event_record_id, default=None)
        self.checkpoint = event_record_id(newest) if newest else 0
        self._fingerprint = _fingerprint(newest) if newest else None
        return self.checkpoint

    def resume(self) -> int:
        """Continue after the last event that was read, also when SiberAI was closed in between.

        The first time, this starts at the newest event like `establish_baseline`.
        """

        self._remembers = self.storage is not None
        saved = self.storage.watch_position(SYSMON_CHANNEL) if self.storage is not None else None
        if saved is None:
            self.establish_baseline()
            self._save_position()
            return self.checkpoint or 0

        self.checkpoint, self._fingerprint = saved
        self._saved = self.checkpoint
        found = self._log_range()
        if found is None:
            self.notices.append("The Sysmon log is empty. SiberAI reads new events when they arrive.")
            return self.checkpoint
        oldest, newest = found
        if newest < self.checkpoint or (oldest <= self.checkpoint and not self._last_event_is_unchanged()):
            self._read_from_start()
        elif oldest > self.checkpoint + 1:
            self.notices.append(
                f"Windows removed up to {oldest - self.checkpoint - 1} older record(s) from the Sysmon log before "
                "SiberAI could read them. A larger Sysmon log keeps events longer."
            )
        return self.checkpoint

    def _last_event_is_unchanged(self) -> bool:
        if not self.checkpoint:
            return True
        found = [parse_sysmon_xml(xml) for xml in self._newer_collector(self.checkpoint - 1, limit=1)]
        return any(
            event_record_id(data) == self.checkpoint and _fingerprint(data) == self._fingerprint for data in found
        )

    def _read_from_start(self) -> None:
        self.notices.append(_LOG_REPLACED)
        self.checkpoint, self._fingerprint = 0, None

    def _save_position(self) -> None:
        if self._remembers and self.storage is not None and self.checkpoint not in (None, self._saved):
            self.storage.save_watch_position(SYSMON_CHANNEL, self.checkpoint, self._fingerprint)
            self._saved = self.checkpoint

    def _check_quiet_log(self) -> None:
        """Without this, a cleared log whose numbers start again would never look new."""

        self._quiet_polls += 1
        if self._quiet_polls % _POLLS_BETWEEN_LOG_CHECKS or not self.checkpoint:
            return
        found = self._log_range()
        if found is not None and found[1] < self.checkpoint:
            self._read_from_start()

    def poll(self) -> list[ProcessedEvent]:
        if self.checkpoint is None:
            raise RuntimeError("watch baseline has not been established")
        try:
            return self._poll()
        finally:
            # Also after an error or Ctrl+C, so the events before it are not read again.
            self._save_position()

    def _poll(self) -> list[ProcessedEvent]:
        parsed = [parse_sysmon_xml(xml) for xml in self._newer_collector(self.checkpoint, limit=self.batch_size)]
        self.has_more = len(parsed) >= self.batch_size
        if parsed:
            self._quiet_polls = 0
        elif self._remembers:
            self._check_quiet_log()
        ordered = sorted(
            ((event_record_id(data), data) for data in parsed),
            key=lambda item: item[0],
        )
        processed: list[ProcessedEvent] = []
        for record_id, data in ordered:
            if record_id <= self.checkpoint:
                continue
            try:
                event = normalize_sysmon_event(data)
            except UnsupportedEventError:
                self._passed(record_id, data)
                continue
            except ValueError as error:
                # Reading the same damaged event again would stop the watch from moving on.
                logger.warning("Skipped damaged Sysmon event %s: %s", record_id, error)
                self._passed(record_id, data)
                continue
            if self.storage is not None:
                self._store(event, record_id)
            detections = detect(event)
            if self.storage is not None:
                for detection in detections:
                    self.storage.store_detection(detection)
            correlation = correlate(event, detections, self.storage) if self.storage is not None else None
            analysis = None
            if self.storage is not None and correlation and correlation.incident:
                detail = self.storage.get_incident_detail(correlation.incident.incident_id)
                if detail is None:
                    raise RuntimeError("correlated incident detail could not be loaded")
                analysis = self.storage.store_analysis(
                    analyze_incident(detail.incident, detail.events, detail.detections)
                )
            processed.append(ProcessedEvent(record_id, event, detections, correlation, analysis))
            self._passed(record_id, data)
        return processed

    def _passed(self, record_id: int, data: dict[str, object]) -> None:
        self.checkpoint, self._fingerprint = record_id, _fingerprint(data)

    def _store(self, event: SecurityEvent, record_id: int) -> None:
        """Save an event. After a cleared log, a new event can have the number of an older one."""

        if self.storage.store_event(event, record_id):
            return
        saved = self.storage.get_event(event.event_id)
        if saved is not None and saved.timestamp != event.timestamp:
            event.event_id += f":{event.timestamp.astimezone(timezone.utc):%Y%m%dT%H%M%S%f}"
            self.storage.store_event(event, record_id)


class Cleanup:
    """Once a day, deletes old events that nothing refers to. One small batch at a time, so reading goes on."""

    EVERY = timedelta(days=1)
    BATCH = 5000

    def __init__(self, storage: SQLiteStorage, keep_days: int) -> None:
        self._storage = storage
        self._keep = timedelta(days=keep_days)
        self._next: datetime | None = None
        self.deleted = 0

    def step(self, now: datetime | None = None) -> bool:
        """Delete one batch when it is time. Returns True while more old events are waiting."""

        now = now or datetime.now(timezone.utc)
        if not self._keep or (self._next is not None and now < self._next):
            return False
        deleted = self._storage.delete_old_events(now - self._keep, self.BATCH)
        self.deleted += deleted
        if deleted == self.BATCH:
            return True
        self._next = now + self.EVERY
        return False
