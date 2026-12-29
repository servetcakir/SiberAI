import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from engine.correlation.engine import CORRELATION_WINDOW_SECONDS, correlate
from engine.detection.engine import detect
from engine.ingestion.sysmon import normalize_process_create
from engine.models.event import SecurityEvent
from engine.models.incident import IncidentStatus
from engine.storage.sqlite import SQLiteStorage

START = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
RUN_KEY = r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v a /d b.exe"
LSASS = "procdump.exe -ma lsass.exe out.dmp"


class ProcessChainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = TemporaryDirectory()
        self.storage = SQLiteStorage(Path(self.directory.name) / "chain.db")

    def tearDown(self) -> None:
        self.storage.close()
        self.directory.cleanup()

    def run_process(self, guid, process, command_line, parent=None, parent_guid=None, *, second=0, host="PC"):
        event = SecurityEvent(
            event_id=guid, timestamp=START + timedelta(seconds=second), source_type="sysmon",
            category="process_creation", host=host, process=process, parent_process=parent,
            command_line=command_line, process_guid=guid, parent_process_guid=parent_guid,
        )
        return self.process(event)

    def connect(self, guid, event_id, *, second=0):
        return self.process(SecurityEvent(
            event_id=event_id, timestamp=START + timedelta(seconds=second), source_type="sysmon",
            category="network_connection", host="PC", process_guid=guid, destination_ip="203.0.113.10",
        ))

    def process(self, event):
        detections = detect(event)
        self.storage.store_event(event)
        for item in detections:
            self.storage.store_detection(item)
        return correlate(event, detections, self.storage).incident

    def test_chain_of_child_processes_is_one_incident(self) -> None:
        self.run_process("word", "WINWORD.EXE", "winword.exe a.docm", "explorer.exe", "desktop")
        self.run_process("cmd", "cmd.exe", "cmd.exe /c a.bat", "WINWORD.EXE", "word", second=1)
        self.run_process("ps", "powershell.exe", "powershell.exe -enc AAAA", "cmd.exe", "cmd", second=2)
        self.run_process("reg", "reg.exe", RUN_KEY, "powershell.exe", "ps", second=3)
        incident = self.run_process("dump", "procdump.exe", LSASS, "powershell.exe", "ps", second=4)
        self.assertEqual(len(self.storage.recent_incidents()), 1)
        self.assertEqual(set(incident.event_ids), {"word", "cmd", "ps", "reg", "dump"})
        self.assertEqual(incident.severity.value, "critical")

    def test_undetected_ancestors_are_attached_as_context(self) -> None:
        self.run_process("shell", "cmd.exe", "cmd.exe", "explorer.exe", "desktop")
        incident = self.run_process("reg", "reg.exe", RUN_KEY, "cmd.exe", "shell", second=1)
        self.assertEqual(set(incident.event_ids), {"shell", "reg"})

    def test_separate_programs_from_the_desktop_stay_separate(self) -> None:
        self.run_process("desktop", "explorer.exe", "explorer.exe", "userinit.exe", "init")
        first = self.run_process("a", "reg.exe", RUN_KEY, "explorer.exe", "desktop", second=1)
        second = self.run_process("b", "procdump.exe", LSASS, "explorer.exe", "desktop", second=2)
        self.assertNotEqual(first.incident_id, second.incident_id)
        self.assertEqual(first.event_ids, ["a"])

    def test_detected_siblings_join_even_when_the_parent_was_not_recorded(self) -> None:
        first = self.run_process("a", "reg.exe", RUN_KEY, "cmd.exe", "unseen")
        second = self.run_process("b", "procdump.exe", LSASS, "cmd.exe", "unseen", second=1)
        self.assertEqual(first.incident_id, second.incident_id)

    def test_clean_sibling_does_not_join(self) -> None:
        self.run_process("a", "reg.exe", RUN_KEY, "cmd.exe", "shell")
        self.assertIsNone(self.run_process("b", "notepad.exe", "notepad.exe", "cmd.exe", "shell", second=1))

    def test_medium_detection_seen_earlier_joins_when_incident_opens(self) -> None:
        self.assertIsNone(self.run_process(
            "task", "schtasks.exe", "schtasks /create /tn a /tr b.exe", "cmd.exe", "shell"))
        incident = self.run_process("reg", "reg.exe", RUN_KEY, "cmd.exe", "shell", second=1)
        self.assertEqual(set(incident.event_ids), {"task", "reg"})
        self.assertEqual(len(incident.detection_ids), 2)

    def test_clean_descendants_and_their_connections_join(self) -> None:
        self.run_process("ps", "powershell.exe", "powershell.exe -enc AAAA", "explorer.exe", "desktop")
        self.run_process("child", "a.exe", "a.exe", "powershell.exe", "ps", second=1)
        incident = self.connect("child", "net", second=2)
        self.assertEqual(set(incident.event_ids), {"ps", "child", "net"})

    def test_branches_join_through_a_shared_ancestor(self) -> None:
        self.run_process("root", "cmd.exe", "cmd.exe", "explorer.exe", "desktop")
        self.run_process("a", "a.exe", "a.exe", "cmd.exe", "root", second=1)
        first = self.run_process("reg", "reg.exe", RUN_KEY, "a.exe", "a", second=2)
        self.run_process("b", "b.exe", "b.exe", "cmd.exe", "root", second=3)
        second = self.run_process("dump", "procdump.exe", LSASS, "b.exe", "b", second=4)
        self.assertEqual(first.incident_id, second.incident_id)
        self.assertEqual(set(second.event_ids), {"root", "a", "reg", "b", "dump"})

    def test_other_host_and_late_child_do_not_join(self) -> None:
        first = self.run_process("ps", "powershell.exe", "powershell.exe -enc AAAA", "explorer.exe", "desktop")
        other = self.run_process("reg", "reg.exe", RUN_KEY, "powershell.exe", "ps", second=1, host="OTHER")
        late = self.run_process(
            "late", "reg.exe", RUN_KEY, "powershell.exe", "ps", second=CORRELATION_WINDOW_SECONDS + 1)
        self.assertEqual(len({first.incident_id, other.incident_id, late.incident_id}), 3)

    def test_a_reviewed_incident_stays_as_it_was_and_a_new_attack_opens_another(self) -> None:
        for status in (IncidentStatus.CLOSED, IncidentStatus.FALSE_ALARM):
            with self.subTest(status=status):
                shell = f"shell-{status.value}"
                self.run_process(shell, "cmd.exe", "cmd.exe", "explorer.exe", "desktop")
                first = self.run_process(f"reg-{status.value}", "reg.exe", RUN_KEY, "cmd.exe", shell, second=1)
                self.assertTrue(self.storage.set_incident_status(first.incident_id, status))
                before = self.storage.get_incident(first.incident_id)

                self.assertIsNone(self.run_process(f"clean-{status.value}", "whoami.exe", "whoami", "cmd.exe", shell, second=2))
                second = self.run_process(f"dump-{status.value}", "procdump.exe", LSASS, "cmd.exe", shell, second=3)

                self.assertNotEqual(second.incident_id, first.incident_id)
                self.assertEqual((second.status, second.severity.value), (IncidentStatus.OPEN, "critical"))
                self.assertEqual(self.storage.get_incident(first.incident_id), before)

    def test_open_incidents_are_listed_before_reviewed_ones(self) -> None:
        first = self.run_process("a", "reg.exe", RUN_KEY, "explorer.exe", "desktop")
        second = self.run_process("b", "procdump.exe", LSASS, "explorer.exe", "desktop", second=1)
        self.storage.set_incident_status(second.incident_id, IncidentStatus.CLOSED)
        self.assertEqual([item.incident_id for item in self.storage.recent_incidents()], [first.incident_id, second.incident_id])
        self.assertEqual([item.incident_id for item in self.storage.recent_incidents(1)], [first.incident_id])

    def test_parent_loop_does_not_hang(self) -> None:
        self.run_process("a", "a.exe", "a.exe", "b.exe", "b")
        incident = self.run_process("b", "reg.exe", RUN_KEY, "a.exe", "a", second=1)
        self.assertEqual(set(incident.event_ids), {"a", "b"})


class ParentGuidTests(unittest.TestCase):
    base = {"UtcTime": "2026-12-01 12:00:00.000", "ProcessGuid": "{A}"}

    def test_parent_guid_and_original_name_are_normalized(self) -> None:
        event = normalize_process_create({**self.base, "ParentProcessGuid": "{B}", "OriginalFileName": "Cmd.Exe"})
        self.assertEqual((event.parent_process_guid, event.original_file_name), ("{B}", "Cmd.Exe"))

    def test_empty_values_are_unknown(self) -> None:
        for guid in ("{00000000-0000-0000-0000-000000000000}", "", "-"):
            event = normalize_process_create({**self.base, "ParentProcessGuid": guid, "OriginalFileName": "?"})
            self.assertIsNone(event.parent_process_guid)
            self.assertIsNone(event.original_file_name)

    def test_older_database_gets_parent_guid_from_saved_events(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "old.db"
            with SQLiteStorage(path) as storage:
                storage.store_event(normalize_process_create({**self.base, "ParentProcessGuid": "{B}"}))
            connection = sqlite3.connect(path)
            connection.execute("DROP INDEX idx_events_parent_process_guid")
            connection.execute("ALTER TABLE events DROP COLUMN parent_process_guid")
            connection.commit()
            connection.close()
            with SQLiteStorage(path) as storage:
                self.assertEqual(storage.get_event("{A}").parent_process_guid, "{B}")


if __name__ == "__main__":
    unittest.main()
