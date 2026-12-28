import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from engine.analysis.process_tree import build_process_tree
from engine.demo import SAMPLE_FILE, SNAPSHOT, load_demo, run_demo, sample_file_text, snapshot_text
from engine.storage.sqlite import SQLiteStorage


class DemoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.storage = SQLiteStorage(":memory:")
        self.count = load_demo(self.storage, datetime(2026, 12, 1, tzinfo=timezone.utc))
        self.incidents = {item.host: item for item in self.storage.recent_incidents()}

    def tearDown(self) -> None:
        self.storage.close()

    def tree(self, host):
        detail = self.storage.get_incident_detail(self.incidents[host].incident_id)
        return build_process_tree(detail.events, detail.detections)

    def test_attack_is_one_incident_and_routine_work_is_none(self) -> None:
        self.assertEqual(self.count, 27)
        self.assertEqual(len(self.storage.recent_incidents()), 2)
        self.assertEqual(set(self.incidents), {"PC-01", "PC-03"})
        self.assertEqual(self.storage.get_analysis(self.incidents["PC-01"].incident_id).verdict.value, "malicious")
        self.assertEqual(self.storage.get_analysis(self.incidents["PC-03"].incident_id).verdict.value, "suspicious")

    def test_tree_shows_the_attack_in_order(self) -> None:
        self.assertEqual([(node.depth, node.process) for node in self.tree("PC-01")], [
            (0, "explorer.exe"), (1, "WINWORD.EXE"), (2, "cmd.exe"), (3, "powershell.exe"), (4, "whoami.exe"),
            (4, "reg.exe"), (4, "updater.exe"), (4, "vssadmin.exe"), (4, "wevtutil.exe"),
        ])
        nodes = {node.process: node for node in self.tree("PC-01")}
        self.assertFalse(nodes["explorer.exe"].in_incident)
        self.assertEqual(
            [item.category for item in nodes["powershell.exe"].activity], ["dns_query", "file_creation", "registry_change"])
        self.assertEqual(nodes["powershell.exe"].connections[0].destination_ip, "203.0.113.10")
        self.assertEqual(
            {item.rule_id for item in nodes["updater.exe"].detections}, {"DET-CRED-002", "DET-DEFENSE-003"})

    def test_tree_keeps_every_process_when_parents_form_a_loop(self) -> None:
        detail = self.storage.get_incident_detail(self.incidents["PC-01"].incident_id)
        first, second = [item for item in detail.events if item.category == "process_creation"][:2]
        first.parent_process_guid, second.parent_process_guid = second.process_guid, first.process_guid
        self.assertEqual(len(build_process_tree([first, second], [])), 2)

    def test_demo_does_not_write_to_an_existing_database(self) -> None:
        with TemporaryDirectory() as directory, redirect_stdout(StringIO()) as output:
            path = Path(directory) / "demo.db"
            run_demo(path)
            before = path.read_bytes()
            with self.assertRaises(FileExistsError):
                run_demo(path)
            self.assertEqual(path.read_bytes(), before)
        self.assertIn("Verdict: MALICIOUS", output.getvalue())

    def test_order_does_not_depend_on_the_clock(self) -> None:
        # The Windows clock is coarse, so several rows can be saved at the same moment.
        with patch("engine.storage.sqlite._utc_now_text", return_value="2026-12-01T00:00:00Z"):
            self.assertEqual(snapshot_text(), SNAPSHOT.read_text(encoding="utf-8"))

    def test_website_snapshot_matches_the_engine(self) -> None:
        self.assertEqual(
            SNAPSHOT.read_text(encoding="utf-8"), snapshot_text(),
            "Run `python -m engine.demo` to update the website demo data.",
        )

    def test_sample_file_matches_the_engine(self) -> None:
        self.assertEqual(
            SAMPLE_FILE.read_text(encoding="utf-8"), sample_file_text(),
            "Run `python -m engine.demo` to update the sample file.",
        )


if __name__ == "__main__":
    unittest.main()
