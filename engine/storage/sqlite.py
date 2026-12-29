import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from engine.ingestion.sysmon import known_text
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent
from engine.models.incident import Incident, IncidentStatus
from engine.models.analysis import (
    AnalysisEvidence, EvidenceType, IncidentAnalysis, ReasonCode, RecommendedAction, Verdict,
)


class StorageError(RuntimeError):
    """Raised when persistent event or detection storage fails."""


@dataclass(slots=True)
class StoredEvent:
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
    raw: dict[str, Any] | None
    created_at: datetime


@dataclass(slots=True)
class StoredDetection:
    detection_id: str
    event_id: str
    rule_id: str
    title: str
    severity: Severity
    risk_score: int
    description: str
    mitre_techniques: list[str]
    evidence: dict[str, Any]
    created_at: datetime
    event_timestamp: datetime | None = None
    host: str | None = None
    process: str | None = None


@dataclass(slots=True)
class RuleCount:
    rule_id: str
    title: str
    severity: Severity
    count: int


@dataclass(slots=True)
class StorageSummary:
    events: int
    detections: int
    open_incidents: int
    hosts: int
    last_event_at: datetime | None
    detections_by_severity: dict[Severity, int]
    top_rules: list[RuleCount]


@dataclass(slots=True)
class EventLink:
    """The fields needed to place one event in a process tree."""

    event_id: str
    category: str
    process: str | None
    process_guid: str | None
    parent_process: str | None
    parent_process_guid: str | None
    detected: bool


@dataclass(slots=True)
class IncidentDetail:
    incident: Incident
    events: list[StoredEvent]
    detections: list[StoredDetection]


class SQLiteStorage:
    """Small SQLite store with immutable, first-write-wins inserts."""

    def __init__(self, database: str | Path = Path("data/siberai.db")) -> None:
        self.database = str(database)
        if self.database != ":memory:":
            Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        try:
            # The API opens, uses and closes a connection in turn, but not always on the same thread.
            self._connection = sqlite3.connect(self.database, check_same_thread=False)
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA foreign_keys = ON")
            if self.database != ":memory:":
                # Lets the console read while the engine writes, and makes saving many events fast.
                self._connection.execute("PRAGMA journal_mode = WAL")
                self._connection.execute("PRAGMA synchronous = NORMAL")
            self.initialize()
        except sqlite3.Error as error:
            raise StorageError(f"Unable to initialize SQLite database: {error}") from error

    def __enter__(self) -> "SQLiteStorage":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        self._connection.close()

    def initialize(self) -> None:
        schema = """
        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            record_id INTEGER,
            timestamp TEXT NOT NULL,
            source_type TEXT NOT NULL,
            category TEXT NOT NULL,
            host TEXT,
            user TEXT,
            process TEXT,
            parent_process TEXT,
            command_line TEXT,
            source_ip TEXT,
            destination_ip TEXT,
            raw_json TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS detections (
            detection_id TEXT PRIMARY KEY,
            event_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
            description TEXT NOT NULL,
            mitre_json TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (event_id) REFERENCES events(event_id)
        );
        CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_detections_created_at ON detections(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_detections_event_id ON detections(event_id);
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            status TEXT NOT NULL,
            severity TEXT NOT NULL,
            risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
            host TEXT,
            process_guid TEXT,
            primary_event_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (primary_event_id) REFERENCES events(event_id)
        );
        CREATE TABLE IF NOT EXISTS incident_events (
            incident_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            PRIMARY KEY (incident_id, event_id),
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id),
            FOREIGN KEY (event_id) REFERENCES events(event_id)
        );
        CREATE TABLE IF NOT EXISTS incident_detections (
            incident_id TEXT NOT NULL,
            detection_id TEXT NOT NULL,
            PRIMARY KEY (incident_id, detection_id),
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id),
            FOREIGN KEY (detection_id) REFERENCES detections(detection_id)
        );
        CREATE INDEX IF NOT EXISTS idx_incidents_updated_at ON incidents(updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_incidents_process_guid ON incidents(process_guid, status);
        CREATE TABLE IF NOT EXISTS incident_analyses (
            analysis_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL UNIQUE,
            verdict TEXT NOT NULL,
            confidence REAL NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
            severity TEXT NOT NULL,
            risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
            reason_codes_json TEXT NOT NULL,
            detection_ids_json TEXT NOT NULL,
            mitre_json TEXT NOT NULL,
            actions_json TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            requires_human_review INTEGER NOT NULL,
            engine_version TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
        );
        CREATE INDEX IF NOT EXISTS idx_incident_analyses_incident_id
            ON incident_analyses(incident_id);
        CREATE INDEX IF NOT EXISTS idx_incident_events_event_id ON incident_events(event_id);
        CREATE INDEX IF NOT EXISTS idx_incidents_primary_event_id ON incidents(primary_event_id);
        CREATE TABLE IF NOT EXISTS watch_positions (
            source TEXT PRIMARY KEY,
            record_id INTEGER NOT NULL,
            fingerprint TEXT,
            updated_at TEXT NOT NULL
        );
        """
        try:
            self._connection.executescript(schema)
            self._upgrade_events_schema()
            self._connection.commit()
        except sqlite3.Error as error:
            raise StorageError(f"Unable to initialize SQLite schema: {error}") from error

    def _upgrade_events_schema(self) -> None:
        existing = {row[1] for row in self._connection.execute("PRAGMA table_info(events)")}
        additions = {
            "process_guid": "TEXT",
            "process_id": "INTEGER",
            "source_port": "INTEGER",
            "destination_port": "INTEGER",
            "protocol": "TEXT",
            "initiated": "INTEGER",
            "source_hostname": "TEXT",
            "destination_hostname": "TEXT",
            "parent_process_guid": "TEXT",
            "original_file_name": "TEXT",
            "file_path": "TEXT",
            "registry_key": "TEXT",
            "registry_value": "TEXT",
            "dns_query": "TEXT",
            "dns_answer": "TEXT",
            "target_process": "TEXT",
            "thread_start": "TEXT",
            "access_rights": "TEXT",
        }
        for column, column_type in additions.items():
            if column not in existing:
                self._connection.execute(f"ALTER TABLE events ADD COLUMN {column} {column_type}")
        if "parent_process_guid" not in existing:
            self._fill_parent_process_guids()
        for column in ("process_guid", "parent_process_guid"):
            self._connection.execute(f"CREATE INDEX IF NOT EXISTS idx_events_{column} ON events({column})")

    def _fill_parent_process_guids(self) -> None:
        """Read the parent of events saved before the column existed from their raw data."""

        rows = self._connection.execute(
            "SELECT event_id, raw_json FROM events WHERE category = 'process_creation'"
        ).fetchall()
        for row in rows:
            raw = json.loads(row["raw_json"] or "null")
            if isinstance(raw, dict):
                self._connection.execute(
                    "UPDATE events SET parent_process_guid = ?, original_file_name = ? WHERE event_id = ?",
                    (known_text(raw, "ParentProcessGuid"), known_text(raw, "OriginalFileName"), row["event_id"]),
                )

    def store_event(self, event: SecurityEvent, record_id: int | None = None) -> bool:
        created_at = _utc_now_text()
        if record_id is None:
            record_id = _record_id_from_raw(event.raw)
        values = (
            event.event_id, record_id, _utc_text(event.timestamp), event.source_type,
            event.category, event.host, event.user, event.process, event.parent_process,
            event.command_line, event.source_ip, event.destination_ip,
            event.process_guid, event.process_id, event.source_port,
            event.destination_port, event.protocol,
            int(event.initiated) if event.initiated is not None else None,
            event.source_hostname, event.destination_hostname,
            event.parent_process_guid, event.original_file_name, event.file_path,
            event.registry_key, event.registry_value, event.dns_query, event.dns_answer,
            event.target_process, event.thread_start, event.access_rights,
            json.dumps(event.raw, sort_keys=True), created_at,
        )
        return self._insert(
            """INSERT OR IGNORE INTO events (
                event_id, record_id, timestamp, source_type, category, host, user,
                process, parent_process, command_line, source_ip, destination_ip,
                process_guid, process_id, source_port, destination_port, protocol,
                initiated, source_hostname, destination_hostname, parent_process_guid,
                original_file_name, file_path, registry_key, registry_value, dns_query, dns_answer,
                target_process, thread_start, access_rights, raw_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            values,
            "event",
        )

    def store_detection(self, detection: Detection) -> bool:
        values = (
            detection.detection_id, detection.event_id, detection.rule_id,
            detection.title, detection.severity.value, detection.risk_score,
            detection.description, json.dumps(detection.mitre_techniques),
            json.dumps(detection.evidence, sort_keys=True), _utc_now_text(),
        )
        return self._insert(
            """INSERT OR IGNORE INTO detections (
                detection_id, event_id, rule_id, title, severity, risk_score,
                description, mitre_json, evidence_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            values,
            "detection",
        )

    def watch_position(self, source: str) -> tuple[int, str | None] | None:
        """The last event read from a log, and what it looked like."""

        rows = self._query("SELECT record_id, fingerprint FROM watch_positions WHERE source = ?", (source,))
        return (rows[0]["record_id"], rows[0]["fingerprint"]) if rows else None

    def save_watch_position(self, source: str, record_id: int, fingerprint: str | None) -> None:
        self._insert(
            "INSERT OR REPLACE INTO watch_positions (source, record_id, fingerprint, updated_at) VALUES (?, ?, ?, ?)",
            (source, record_id, fingerprint, _utc_now_text()), "watch position",
        )

    def delete_old_events(self, before: datetime, limit: int) -> int:
        """Delete up to `limit` events from before a time, and return how many.

        Events that matched a rule or belong to an incident stay. So does the start of a program that was
        still active later, because newer events are traced through it.
        """

        text = _utc_text(before)
        try:
            cursor = self._connection.execute(
                """DELETE FROM events WHERE event_id IN (
                    SELECT e.event_id FROM events e WHERE e.timestamp < ?
                      AND NOT EXISTS (SELECT 1 FROM detections d WHERE d.event_id = e.event_id)
                      AND NOT EXISTS (SELECT 1 FROM incident_events ie WHERE ie.event_id = e.event_id)
                      AND NOT EXISTS (SELECT 1 FROM incidents i WHERE i.primary_event_id = e.event_id)
                      AND NOT (e.category = 'process_creation' AND (
                        EXISTS (SELECT 1 FROM events n WHERE n.process_guid = e.process_guid AND n.timestamp >= ?)
                        OR EXISTS (SELECT 1 FROM events n WHERE n.parent_process_guid = e.process_guid AND n.timestamp >= ?)
                      ))
                    LIMIT ?)""",
                (text, text, text, limit),
            )
            self._connection.commit()
            return cursor.rowcount
        except sqlite3.Error as error:
            self._connection.rollback()
            raise StorageError(f"Unable to delete old events: {error}") from error

    def summary(self) -> StorageSummary:
        totals = self._query(
            """SELECT (SELECT count(*) FROM events) AS events,
                      (SELECT count(*) FROM detections) AS detections,
                      (SELECT count(*) FROM incidents WHERE status = ?) AS open_incidents,
                      (SELECT count(DISTINCT lower(host)) FROM events) AS hosts,
                      (SELECT max(timestamp) FROM events) AS last_event_at""",
            (IncidentStatus.OPEN.value,),
        )[0]
        severities = {row["severity"]: row["total"] for row in self._query(
            "SELECT severity, count(*) AS total FROM detections GROUP BY severity", ()
        )}
        rules = self._query(
            """SELECT rule_id, title, severity, count(*) AS total FROM detections
               GROUP BY rule_id ORDER BY total DESC, rule_id ASC LIMIT 6""", ()
        )
        return StorageSummary(
            events=totals["events"], detections=totals["detections"],
            open_incidents=totals["open_incidents"], hosts=totals["hosts"],
            last_event_at=_parse_datetime(totals["last_event_at"]) if totals["last_event_at"] else None,
            detections_by_severity={item: severities.get(item.value, 0) for item in Severity},
            top_rules=[
                RuleCount(row["rule_id"], row["title"], Severity(row["severity"]), row["total"]) for row in rules
            ],
        )

    def recent_events(self, limit: int = 20) -> list[StoredEvent]:
        _validate_limit(limit)
        rows = self._query(
            "SELECT * FROM events ORDER BY timestamp DESC, record_id DESC, event_id ASC LIMIT ?",
            (limit,),
        )
        return [_stored_event(row) for row in rows]

    def get_event(self, event_id: str) -> StoredEvent | None:
        rows = self._query("SELECT * FROM events WHERE event_id = ?", (event_id,))
        return _stored_event(rows[0]) if rows else None

    def recent_detections(self, limit: int = 20) -> list[StoredDetection]:
        _validate_limit(limit)
        rows = self._query(
            """SELECT d.*, e.timestamp AS event_timestamp, e.host AS host, e.process AS process
               FROM detections d JOIN events e ON e.event_id = d.event_id
               ORDER BY e.timestamp DESC, d.risk_score DESC, d.detection_id ASC LIMIT ?""",
            (limit,),
        )
        return [_stored_detection(row) for row in rows]

    def detections_for_event(self, event_id: str) -> list[StoredDetection]:
        rows = self._query(
            """SELECT d.*, e.timestamp AS event_timestamp, e.host AS host, e.process AS process
               FROM detections d JOIN events e ON e.event_id = d.event_id
               WHERE d.event_id = ? ORDER BY d.risk_score DESC, d.rule_id ASC""",
            (event_id,),
        )
        return [_stored_detection(row) for row in rows]

    def get_detection(self, detection_id: str) -> StoredDetection | None:
        rows = self._query(
            """SELECT d.*, e.timestamp AS event_timestamp, e.host AS host, e.process AS process
               FROM detections d JOIN events e ON e.event_id = d.event_id
               WHERE d.detection_id = ?""",
            (detection_id,),
        )
        return _stored_detection(rows[0]) if rows else None

    def store_incident(self, incident: Incident) -> bool:
        return self._insert(
            """INSERT OR IGNORE INTO incidents (
                incident_id, title, status, severity, risk_score, host, process_guid,
                primary_event_id, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                incident.incident_id, incident.title, incident.status.value,
                incident.severity.value, incident.risk_score, incident.host,
                incident.process_guid, incident.primary_event_id,
                _utc_text(incident.created_at), _utc_text(incident.updated_at),
            ),
            "incident",
        )

    def attach_incident_event(self, incident_id: str, event_id: str) -> bool:
        return self._insert(
            "INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?)",
            (incident_id, event_id), "incident event relationship",
        )

    def attach_incident_detection(self, incident_id: str, detection_id: str) -> bool:
        return self._insert(
            "INSERT OR IGNORE INTO incident_detections (incident_id, detection_id) VALUES (?, ?)",
            (incident_id, detection_id), "incident detection relationship",
        )

    def update_incident(
        self, incident_id: str, *, title: str, severity: Severity,
        risk_score: int, updated_at: datetime,
    ) -> None:
        try:
            cursor = self._connection.execute(
                """UPDATE incidents SET title = ?, severity = ?, risk_score = ?, updated_at = ?
                   WHERE incident_id = ?""",
                (title, severity.value, risk_score, _utc_text(updated_at), incident_id),
            )
            if cursor.rowcount != 1:
                raise StorageError(f"Incident not found: {incident_id}")
            self._connection.commit()
        except sqlite3.Error as error:
            self._connection.rollback()
            raise StorageError(f"Unable to update incident: {error}") from error

    def set_incident_status(self, incident_id: str, status: IncidentStatus) -> bool:
        """Record what a person decided. Returns False for an unknown incident."""

        try:
            cursor = self._connection.execute(
                "UPDATE incidents SET status = ? WHERE incident_id = ?", (status.value, incident_id)
            )
            self._connection.commit()
            return cursor.rowcount == 1
        except sqlite3.Error as error:
            self._connection.rollback()
            raise StorageError(f"Unable to update incident status: {error}") from error

    def incident_rule_titles(self, incident_id: str) -> list[str]:
        rows = self._query(
            """SELECT DISTINCT d.title FROM detections d
               JOIN incident_detections id ON id.detection_id = d.detection_id
               WHERE id.incident_id = ? ORDER BY d.title""",
            (incident_id,),
        )
        return [row["title"] for row in rows]

    def recent_incidents(self, limit: int = 20) -> list[Incident]:
        """Open incidents first, so a long list of closed ones never hides them."""

        _validate_limit(limit)
        rows = self._query(
            "SELECT * FROM incidents ORDER BY status = ? DESC, updated_at DESC, incident_id ASC LIMIT ?",
            (IncidentStatus.OPEN.value, limit),
        )
        return [self._stored_incident(row) for row in rows]

    def highest_risk_incidents(self, limit: int = 20) -> list[Incident]:
        _validate_limit(limit)
        rows = self._query(
            """SELECT i.* FROM incidents i JOIN events p ON p.event_id = i.primary_event_id
               ORDER BY i.risk_score DESC, p.timestamp ASC, i.incident_id ASC LIMIT ?""",
            (limit,),
        )
        return [self._stored_incident(row) for row in rows]

    def get_incident(self, incident_id: str) -> Incident | None:
        rows = self._query("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        return self._stored_incident(rows[0]) if rows else None

    def get_incident_detail(self, incident_id: str) -> IncidentDetail | None:
        incident = self.get_incident(incident_id)
        if incident is None:
            return None
        event_rows = self._query(
            """SELECT e.* FROM events e JOIN incident_events ie ON ie.event_id = e.event_id
               WHERE ie.incident_id = ? ORDER BY e.timestamp ASC, e.record_id ASC""",
            (incident_id,),
        )
        detection_rows = self._query(
            """SELECT d.*, e.timestamp AS event_timestamp, e.host AS host, e.process AS process
               FROM detections d JOIN incident_detections id ON id.detection_id = d.detection_id
               JOIN events e ON e.event_id = d.event_id
               WHERE id.incident_id = ?
               ORDER BY e.timestamp ASC, d.risk_score DESC, d.detection_id ASC""",
            (incident_id,),
        )
        return IncidentDetail(
            incident=incident,
            events=[_stored_event(row) for row in event_rows],
            detections=[_stored_detection(row) for row in detection_rows],
        )

    def open_incidents_near(
        self, host: str | None, timestamp: datetime, window_seconds: int,
    ) -> list[Incident]:
        """Open incidents on a host whose first event is within the time window, newest first."""

        rows = self._query(
            """SELECT i.* FROM incidents i JOIN events p ON p.event_id = i.primary_event_id
               WHERE i.status = ?
                 AND (i.host IS NULL OR ? IS NULL OR lower(i.host) = lower(?))
                 AND abs(strftime('%s', p.timestamp) - strftime('%s', ?)) <= ?
               ORDER BY i.updated_at DESC, i.incident_id ASC""",
            (IncidentStatus.OPEN.value, host, host, _utc_text(timestamp), window_seconds),
        )
        return [self._stored_incident(row) for row in rows]

    def incident_links(self, incident_id: str) -> list[EventLink]:
        rows = self._query(
            f"""SELECT {_LINK_COLUMNS} FROM events e
                JOIN incident_events ie ON ie.event_id = e.event_id
                WHERE ie.incident_id = ? ORDER BY e.timestamp ASC, e.record_id ASC""",
            (incident_id,),
        )
        return [_event_link(row) for row in rows]

    def links_for_process(
        self, process_guid: str, host: str | None, timestamp: datetime, window_seconds: int,
    ) -> list[EventLink]:
        """Events of one process and of its direct children, within the time window."""

        rows = self._query(
            f"""SELECT {_LINK_COLUMNS} FROM events e
                WHERE (e.process_guid = ? OR e.parent_process_guid = ?)
                  AND (e.host IS NULL OR ? IS NULL OR lower(e.host) = lower(?))
                  AND abs(strftime('%s', e.timestamp) - strftime('%s', ?)) <= ?
                ORDER BY e.timestamp ASC, e.record_id ASC""",
            (process_guid, process_guid, host, host, _utc_text(timestamp), window_seconds),
        )
        return [_event_link(row) for row in rows]

    def process_creation(self, process_guid: str, host: str | None) -> EventLink | None:
        rows = self._query(
            f"""SELECT {_LINK_COLUMNS} FROM events e
                WHERE e.process_guid = ? AND e.category = 'process_creation'
                  AND (e.host IS NULL OR ? IS NULL OR lower(e.host) = lower(?)) LIMIT 1""",
            (process_guid, host, host),
        )
        return _event_link(rows[0]) if rows else None

    def _stored_incident(self, row: sqlite3.Row) -> Incident:
        event_ids = [item[0] for item in self._query(
            "SELECT event_id FROM incident_events WHERE incident_id = ? ORDER BY event_id", (row["incident_id"],)
        )]
        detection_ids = [item[0] for item in self._query(
            "SELECT detection_id FROM incident_detections WHERE incident_id = ? ORDER BY detection_id", (row["incident_id"],)
        )]
        return Incident(
            incident_id=row["incident_id"], title=row["title"],
            status=IncidentStatus(row["status"]), severity=Severity(row["severity"]),
            risk_score=row["risk_score"], created_at=_parse_datetime(row["created_at"]),
            updated_at=_parse_datetime(row["updated_at"]), host=row["host"],
            process_guid=row["process_guid"], primary_event_id=row["primary_event_id"],
            event_ids=event_ids, detection_ids=detection_ids,
        )

    def store_analysis(self, analysis: IncidentAnalysis) -> IncidentAnalysis:
        existing = self.get_analysis(analysis.incident_id)
        created_at = existing.created_at if existing is not None else analysis.created_at
        evidence_json = json.dumps([
            {key: (value.value if isinstance(value, EvidenceType) else value) for key, value in asdict(item).items()}
            for item in analysis.evidence
        ], sort_keys=True)
        values = (
            analysis.analysis_id, analysis.incident_id, analysis.verdict.value,
            analysis.confidence, analysis.severity.value, analysis.risk_score,
            json.dumps([item.value for item in analysis.reason_codes]),
            json.dumps(analysis.contributing_detection_ids),
            json.dumps(analysis.mitre_techniques),
            json.dumps([item.value for item in analysis.recommended_actions]),
            evidence_json, int(analysis.requires_human_review), analysis.engine_version,
            _utc_text(created_at), _utc_text(analysis.updated_at),
        )
        try:
            self._connection.execute(
                """INSERT INTO incident_analyses (
                    analysis_id, incident_id, verdict, confidence, severity, risk_score,
                    reason_codes_json, detection_ids_json, mitre_json, actions_json,
                    evidence_json, requires_human_review, engine_version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    analysis_id=excluded.analysis_id, verdict=excluded.verdict,
                    confidence=excluded.confidence, severity=excluded.severity,
                    risk_score=excluded.risk_score, reason_codes_json=excluded.reason_codes_json,
                    detection_ids_json=excluded.detection_ids_json, mitre_json=excluded.mitre_json,
                    actions_json=excluded.actions_json, evidence_json=excluded.evidence_json,
                    requires_human_review=excluded.requires_human_review,
                    engine_version=excluded.engine_version, updated_at=excluded.updated_at""",
                values,
            )
            self._connection.commit()
        except sqlite3.Error as error:
            self._connection.rollback()
            raise StorageError(f"Unable to store incident analysis: {error}") from error
        stored = self.get_analysis(analysis.incident_id)
        if stored is None:
            raise StorageError("Unable to retrieve stored incident analysis")
        return stored

    def get_analysis(self, incident_id: str) -> IncidentAnalysis | None:
        rows = self._query("SELECT * FROM incident_analyses WHERE incident_id = ?", (incident_id,))
        return _stored_analysis(rows[0]) if rows else None

    def _insert(self, sql: str, values: tuple[object, ...], label: str) -> bool:
        try:
            cursor = self._connection.execute(sql, values)
            self._connection.commit()
            return cursor.rowcount == 1
        except sqlite3.Error as error:
            self._connection.rollback()
            raise StorageError(f"Unable to store {label}: {error}") from error

    def _query(self, sql: str, values: tuple[object, ...]) -> list[sqlite3.Row]:
        try:
            return list(self._connection.execute(sql, values))
        except sqlite3.Error as error:
            raise StorageError(f"Unable to query SQLite database: {error}") from error


_LINK_COLUMNS = """e.event_id, e.category, e.process, e.process_guid, e.parent_process,
    e.parent_process_guid,
    EXISTS (SELECT 1 FROM detections d WHERE d.event_id = e.event_id) AS detected"""


def _event_link(row: sqlite3.Row) -> EventLink:
    return EventLink(
        event_id=row["event_id"], category=row["category"], process=row["process"],
        process_guid=row["process_guid"], parent_process=row["parent_process"],
        parent_process_guid=row["parent_process_guid"], detected=bool(row["detected"]),
    )


def _utc_text(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("stored timestamps must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _utc_now_text() -> str:
    return _utc_text(datetime.now(timezone.utc))


def _parse_datetime(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _record_id_from_raw(raw: dict[str, Any] | None) -> int | None:
    system = raw.get("_System") if isinstance(raw, dict) else None
    value = system.get("RecordID") if isinstance(system, dict) else None
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError) as error:
        raise ValueError(f"Invalid event record ID: {value!r}") from error


def _validate_limit(limit: int) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("limit must be an integer between 1 and 1000")


def _stored_event(row: sqlite3.Row) -> StoredEvent:
    return StoredEvent(
        event_id=row["event_id"], record_id=row["record_id"],
        timestamp=_parse_datetime(row["timestamp"]), source_type=row["source_type"],
        category=row["category"], host=row["host"], user=row["user"],
        process=row["process"], parent_process=row["parent_process"],
        command_line=row["command_line"], source_ip=row["source_ip"],
        destination_ip=row["destination_ip"], process_guid=row["process_guid"],
        process_id=row["process_id"], source_port=row["source_port"],
        destination_port=row["destination_port"], protocol=row["protocol"],
        initiated=bool(row["initiated"]) if row["initiated"] is not None else None,
        source_hostname=row["source_hostname"], destination_hostname=row["destination_hostname"],
        parent_process_guid=row["parent_process_guid"], original_file_name=row["original_file_name"],
        file_path=row["file_path"], registry_key=row["registry_key"], registry_value=row["registry_value"],
        dns_query=row["dns_query"], dns_answer=row["dns_answer"], target_process=row["target_process"],
        thread_start=row["thread_start"], access_rights=row["access_rights"],
        raw=json.loads(row["raw_json"]),
        created_at=_parse_datetime(row["created_at"]),
    )


def _stored_detection(row: sqlite3.Row) -> StoredDetection:
    return StoredDetection(
        detection_id=row["detection_id"], event_id=row["event_id"],
        rule_id=row["rule_id"], title=row["title"], severity=Severity(row["severity"]),
        risk_score=row["risk_score"], description=row["description"],
        mitre_techniques=json.loads(row["mitre_json"]),
        evidence=json.loads(row["evidence_json"]),
        created_at=_parse_datetime(row["created_at"]),
        event_timestamp=_parse_datetime(row["event_timestamp"]) if "event_timestamp" in row.keys() else None,
        host=row["host"] if "host" in row.keys() else None,
        process=row["process"] if "process" in row.keys() else None,
    )


def _stored_analysis(row: sqlite3.Row) -> IncidentAnalysis:
    evidence = [
        AnalysisEvidence(
            type=EvidenceType(item["type"]),
            event_id=item["event_id"],
            detection_id=item.get("detection_id"),
            rule_id=item.get("rule_id"),
            process_guid=item.get("process_guid"),
            destination_ip=item.get("destination_ip"),
            destination_port=item.get("destination_port"),
        )
        for item in json.loads(row["evidence_json"])
    ]
    return IncidentAnalysis(
        analysis_id=row["analysis_id"], incident_id=row["incident_id"],
        verdict=Verdict(row["verdict"]), confidence=row["confidence"],
        severity=Severity(row["severity"]), risk_score=row["risk_score"],
        reason_codes=[ReasonCode(item) for item in json.loads(row["reason_codes_json"])],
        contributing_detection_ids=json.loads(row["detection_ids_json"]),
        mitre_techniques=json.loads(row["mitre_json"]),
        recommended_actions=[RecommendedAction(item) for item in json.loads(row["actions_json"])],
        evidence=evidence,
        requires_human_review=bool(row["requires_human_review"]),
        engine_version=row["engine_version"],
        created_at=_parse_datetime(row["created_at"]),
        updated_at=_parse_datetime(row["updated_at"]),
    )
