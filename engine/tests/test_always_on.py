"""Resuming after a stop, deleting old events, and running every part together."""

import argparse
import os
import signal
import subprocess
import sys
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.request import urlopen

from engine.__main__ import _keep_days, main, run_watch
from engine.demo import demo_events
from engine.ingestion.windows_event_log import read_log_range
from engine.start import API_PORT, CONSOLE_PORT, ROOT, StartError, build_is_current, port_in_use, run_all
from engine.storage.sqlite import SQLiteStorage, StorageError
from engine.tests.test_sysmon_xml import sysmon_xml
from engine.watch import Cleanup, SysmonWatch, event_record_id
from engine.ingestion.sysmon_xml import parse_sysmon_xml


START = datetime(2026, 12, 1, 14, 0, tzinfo=timezone.utc)


class FakeLog:
    """A Sysmon log that keeps events until something removes them."""

    def __init__(self, events: list[str]) -> None:
        self.events = events

    def _numbered(self) -> list[tuple[int, str]]:
        return sorted((event_record_id(parse_sysmon_xml(xml)), xml) for xml in self.events)

    def recent(self, limit: int) -> list[str]:
        return [xml for _, xml in self._numbered()[-limit:]]

    def after(self, record_id: int, limit: int) -> list[str]:
        return [xml for number, xml in self._numbered() if number > record_id][:limit]

    def range(self) -> tuple[int, int] | None:
        numbers = [number for number, _ in self._numbered()]
        return (numbers[0], numbers[-1]) if numbers else None

    def watch(self, storage: SQLiteStorage | None, **options) -> SysmonWatch:
        return SysmonWatch(
            recent_collector=self.recent, newer_collector=self.after, log_range=self.range, storage=storage, **options
        )


def read_all(watch: SysmonWatch) -> list[int]:
    numbers = [item.record_id for item in watch.poll()]
    while watch.has_more:
        numbers += [item.record_id for item in watch.poll()]
    return numbers


class DatabaseTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.database = Path(folder.name) / "siberai.db"
        self.storage = SQLiteStorage(self.database)
        self.addCleanup(lambda: self.storage.close())

    def reopen(self) -> None:
        self.storage.close()
        self.storage = SQLiteStorage(self.database)


class ResumeTests(DatabaseTest):
    def setUp(self) -> None:
        super().setUp()
        self.events = demo_events(START)

    def test_first_start_begins_at_the_newest_event(self) -> None:
        log = FakeLog(self.events[:5])
        watch = log.watch(self.storage)
        self.assertEqual(watch.resume(), 5)
        self.assertEqual(read_all(watch), [])
        self.assertEqual(self.storage.watch_position("Microsoft-Windows-Sysmon/Operational")[0], 5)

    def test_events_from_while_it_was_closed_are_read(self) -> None:
        log = FakeLog(self.events[:4])
        log.watch(self.storage).resume()
        self.reopen()
        log.events = self.events
        watch = log.watch(self.storage, batch_size=5)
        self.assertEqual(watch.resume(), 4)
        self.assertEqual(read_all(watch), list(range(5, len(self.events) + 1)))
        self.assertEqual(watch.notices, [])
        self.assertEqual({item.host for item in self.storage.recent_incidents()}, {"PC-01", "PC-03"})

    def test_stopping_in_the_middle_of_an_attack_gives_the_same_incidents(self) -> None:
        def incidents(storage: SQLiteStorage) -> list[tuple]:
            return sorted(
                (item.incident_id, item.title, item.risk_score, tuple(item.event_ids), tuple(item.detection_ids))
                for item in storage.recent_incidents(100)
            )

        with SQLiteStorage(":memory:") as whole:
            watch = FakeLog(self.events).watch(whole)
            watch.checkpoint = 0
            read_all(watch)
            expected = incidents(whole)

        first = FakeLog([]).watch(self.storage)
        first.resume()
        for stop in range(1, len(self.events) + 1):
            self.reopen()
            watch = FakeLog(self.events[:stop]).watch(self.storage)
            watch.resume()
            self.assertEqual(read_all(watch), [stop])
        self.assertEqual(incidents(self.storage), expected)

    def test_an_event_read_twice_after_a_crash_is_counted_once(self) -> None:
        FakeLog([]).watch(self.storage).resume()
        log = FakeLog(self.events)
        watch = log.watch(self.storage)
        watch.resume()
        with patch.object(SysmonWatch, "_save_position"):  # The crash came before the place was saved.
            read_all(watch)
        before = self.storage.summary()
        self.reopen()
        again = log.watch(self.storage)
        self.assertEqual(again.resume(), 0)
        read_all(again)
        self.assertEqual(self.storage.summary(), before)

    def test_the_place_is_saved_when_an_event_in_the_middle_fails(self) -> None:
        FakeLog([]).watch(self.storage).resume()
        watch = FakeLog(self.events).watch(self.storage)
        watch.resume()
        from engine.watch import correlate

        def fail_on_third(event, *args):
            if event.raw["_System"]["RecordID"] == "3":
                raise StorageError("disk full")
            return correlate(event, *args)

        with patch("engine.watch.correlate", side_effect=fail_on_third), self.assertRaises(StorageError):
            watch.poll()
        self.reopen()
        self.assertEqual(FakeLog(self.events).watch(self.storage).resume(), 2)

    def test_removed_events_are_reported(self) -> None:
        FakeLog(self.events[:4]).watch(self.storage).resume()
        watch = FakeLog(self.events[9:]).watch(self.storage)
        self.assertEqual(watch.resume(), 4)
        self.assertIn("up to 5 older record(s)", watch.notices[0])
        self.assertEqual(read_all(watch)[0], 10)

    def test_a_cleared_log_with_new_numbers_is_read_from_the_start(self) -> None:
        FakeLog(self.events).watch(self.storage).resume()
        later = demo_events(START + timedelta(days=1))
        for kept in (3, len(later)):  # Fewer events than before, and as many as before.
            with self.subTest(kept=kept):
                watch = FakeLog(later[:kept]).watch(self.storage)
                self.assertEqual(watch.resume(), 0)
                self.assertIn("cleared or replaced", watch.notices[0])

    def test_a_log_cleared_while_watching_is_noticed(self) -> None:
        log = FakeLog(self.events)
        watch = log.watch(self.storage)
        watch.resume()
        log.events = demo_events(START + timedelta(days=1))[:3]
        found = [number for _ in range(31) for number in read_all(watch)]
        self.assertEqual(found, [1, 2, 3])
        self.assertIn("cleared or replaced", watch.notices[0])

    def test_a_new_event_with_an_old_number_is_not_lost(self) -> None:
        FakeLog([]).watch(self.storage).resume()
        first = FakeLog(self.events).watch(self.storage)
        first.resume()
        read_all(first)
        later = [
            xml.replace("{DE3", "{DE4") for xml in demo_events(START + timedelta(days=1))
        ]
        second = FakeLog(later).watch(self.storage)
        second.resume()
        read_all(second)
        summary = self.storage.summary()
        self.assertEqual(summary.events, 2 * len(self.events))
        self.assertEqual(summary.open_incidents, 4)

    def test_an_empty_log_keeps_the_place(self) -> None:
        FakeLog(self.events).watch(self.storage).resume()
        watch = FakeLog([]).watch(self.storage)
        self.assertEqual(watch.resume(), len(self.events))
        self.assertIn("empty", watch.notices[0])

    def test_notices_are_printed(self) -> None:
        FakeLog(self.events[:4]).watch(self.storage).resume()
        watch = FakeLog(self.events[9:]).watch(self.storage)
        with patch("engine.__main__.time.sleep", side_effect=KeyboardInterrupt), redirect_stdout(StringIO()) as output:
            run_watch(1.0, monitor=watch, quiet=True)
        self.assertIn("[NOTICE] Windows removed", output.getvalue())
        self.assertIn("[INCIDENT]", output.getvalue())
        self.assertNotIn("[OK]", output.getvalue())

    @unittest.skipUnless(os.name == "nt", "needs the Windows event log")
    def test_the_range_of_a_real_windows_log(self) -> None:
        with patch("engine.ingestion.windows_event_log.SYSMON_CHANNEL", "System"):
            oldest, newest = read_log_range()
        self.assertGreater(oldest, 0)
        self.assertGreaterEqual(newest, oldest)


class CleanupTests(DatabaseTest):
    def setUp(self) -> None:
        super().setUp()
        watch = FakeLog(demo_events(START)).watch(self.storage)
        watch.checkpoint = 0
        read_all(watch)
        self.in_incidents = {event for item in self.storage.recent_incidents(100) for event in item.event_ids}
        self.detected = {item.event_id for item in self.storage.recent_detections(100)}

    def events(self) -> set[str]:
        return {item.event_id for item in self.storage.recent_events(1000)}

    def test_only_old_ordinary_events_are_deleted(self) -> None:
        before = self.storage.summary()
        incidents = self.storage.recent_incidents(100)
        self.assertTrue(self.detected - self.in_incidents, "the demo should have a detection outside incidents")
        deleted = self.storage.delete_old_events(START + timedelta(days=1), 1000)
        self.assertGreater(deleted, 0)
        self.assertEqual(self.events(), self.in_incidents | self.detected)
        self.assertEqual(self.storage.summary().detections, before.detections)
        self.assertEqual(self.storage.recent_incidents(100), incidents)

    def test_newer_events_stay(self) -> None:
        before = self.events()
        self.assertEqual(self.storage.delete_old_events(START, 1000), 0)
        self.assertEqual(self.events(), before)

    def test_the_start_of_a_program_that_is_still_active_stays(self) -> None:
        chrome = "{DE300000-0000-0000-0000-000000000002}"
        self.assertIsNotNone(self.storage.process_creation(chrome, "PC-01"))
        later = sysmon_xml(record_id=900).replace("{A23D7E91-7712-0001-8F10-000000001A00}", "{NEW}")
        watch = FakeLog([]).watch(self.storage)
        watch.checkpoint = 899
        watch._newer_collector = lambda *args, **kwargs: [later]
        event = watch.poll()[0].event
        self.storage._connection.execute(
            "UPDATE events SET parent_process_guid = ?, timestamp = '2027-01-15T00:00:00Z' WHERE event_id = ?",
            (chrome, event.event_id),
        )
        self.storage.delete_old_events(START + timedelta(days=30), 1000)
        self.assertIsNotNone(self.storage.process_creation(chrome, "PC-01"))
        self.storage.delete_old_events(START + timedelta(days=90), 1000)
        self.assertIsNone(self.storage.process_creation(chrome, "PC-01"))

    def test_cleanup_runs_in_batches_once_a_day(self) -> None:
        cleanup = Cleanup(self.storage, 30)
        cleanup.BATCH = 1
        now = START + timedelta(days=31)
        ordinary = len(self.events() - self.in_incidents - self.detected)
        steps = 0
        while cleanup.step(now):
            steps += 1
        self.assertEqual((steps, cleanup.deleted), (ordinary, ordinary))
        with patch.object(self.storage, "delete_old_events", return_value=0) as delete:
            cleanup.step(now + timedelta(hours=23))
            delete.assert_not_called()
            cleanup.step(now + timedelta(hours=25))
            delete.assert_called_once()

    def test_zero_days_keeps_everything(self) -> None:
        before = self.events()
        self.assertFalse(Cleanup(self.storage, 0).step(START + timedelta(days=9999)))
        self.assertEqual(self.events(), before)

    def test_days_must_make_sense(self) -> None:
        self.assertEqual(_keep_days("0"), 0)
        for value in ("-1", "1.5", "soon", "99999"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                _keep_days(value)

    def test_the_console_can_read_while_the_engine_writes(self) -> None:
        self.storage._connection.execute("BEGIN IMMEDIATE")
        with SQLiteStorage(self.database) as reader:
            self.assertGreater(reader.summary().events, 0)
        self.storage._connection.rollback()


class StartTests(unittest.TestCase):
    def test_a_build_is_current_until_the_code_changes(self) -> None:
        with TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ("src/page.tsx", "engine/rules.py", "public/analyzer/generated/engine.json", "next.config.ts"):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text("x")
                os.utime(root / name, (1000, 1000))
            self.assertFalse(build_is_current(root))
            (root / ".next").mkdir()
            (root / ".next/BUILD_ID").write_text("x")
            os.utime(root / ".next/BUILD_ID", (2000, 2000))
            os.utime(root / "public/analyzer/generated/engine.json", (3000, 3000))
            self.assertTrue(build_is_current(root))
            os.utime(root / "engine/rules.py", (3000, 3000))
            self.assertFalse(build_is_current(root))

    def test_a_used_port_is_explained(self) -> None:
        with patch("engine.start.port_in_use", return_value=True), self.assertRaisesRegex(StartError, "Port 8000"):
            run_all(Path("unused.db"), lambda check: None)

    def test_missing_parts_are_explained(self) -> None:
        with TemporaryDirectory() as folder, patch("engine.start.port_in_use", return_value=False), \
                patch("engine.start.signal.signal"):
            with patch("engine.start.shutil.which", return_value=None), self.assertRaisesRegex(StartError, "Node.js"):
                run_all(Path("unused.db"), lambda check: None, root=Path(folder))
            with patch("engine.start.shutil.which", return_value="node"), self.assertRaisesRegex(StartError, "npm install"):
                run_all(Path("unused.db"), lambda check: None, root=Path(folder))

    @unittest.skipIf(os.name == "nt", "Windows can watch")
    @patch("sys.argv", ["engine", "--start"])
    def test_other_systems_are_pointed_to_the_demo(self) -> None:
        with patch("sys.stderr", StringIO()) as error, self.assertRaises(SystemExit) as stopped:
            main()
        self.assertEqual(stopped.exception.code, 1)
        self.assertIn("--demo", error.getvalue())

    @patch("sys.argv", ["engine", "--start", "--demo"])
    def test_a_second_copy_leaves_the_demo_database_alone(self) -> None:
        with patch("engine.start.port_in_use", return_value=True), patch("sys.stderr", StringIO()), \
                patch("engine.__main__.create_demo_database") as create, self.assertRaises(SystemExit):
            main()
        create.assert_not_called()

    @unittest.skipUnless(os.environ.get("SIBERAI_TEST_START"), "needs Node.js, the console's packages and free ports")
    def test_every_part_starts_and_stops_together(self) -> None:
        windows = os.name == "nt"
        with TemporaryDirectory() as folder:
            process = subprocess.Popen(
                [sys.executable, "-u", "-m", "engine", "--start", "--demo", "--database", str(Path(folder) / "demo.db")],
                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0,
            )
            lines = []
            try:
                for line in process.stdout:
                    lines.append(line)
                    if "Press Ctrl+C" in line:
                        break
                self.assertIsNone(process.poll(), "".join(lines))
                with urlopen(f"http://localhost:{CONSOLE_PORT}/app/incidents", timeout=30) as response:
                    self.assertIn("Process memory dump through comsvcs.dll", response.read().decode())
                process.send_signal(signal.CTRL_BREAK_EVENT if windows else signal.SIGINT)
                output, _ = process.communicate(timeout=60)
            finally:
                process.kill()
                process.wait()
            self.assertEqual(process.returncode, 0, output)
            self.assertIn("Stopped.", output)
            time.sleep(1)
            self.assertFalse(port_in_use(API_PORT) or port_in_use(CONSOLE_PORT))


if __name__ == "__main__":
    unittest.main()
