import os
import random
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

from engine.demo import SNAPSHOT_START, demo_events, sample_file_text
from engine.file_analysis import analyze_file
from engine.ingestion.event_file import EventFileError, read_event_file
from engine.ingestion.evtx_file import read_evtx_events
from engine.ingestion.sysmon_xml import EVENT_NAMESPACE
from engine.tests.evtx_builder import build_evtx
from engine.tests.test_file_analysis import without_clock


EVENTS = demo_events(SNAPSHOT_START)
CHUNK = 0x10000


def record_numbers(file):
    return [record for _, record in file.events]


class AnyEventId:
    def __contains__(self, _item) -> bool:
        return True


class ReadEvtxTests(unittest.TestCase):
    def test_result_is_the_same_as_the_xml_file(self) -> None:
        expected = analyze_file(sample_file_text().encode())
        for per_chunk in (4, 20):
            with self.subTest(per_chunk=per_chunk):
                self.assertEqual(without_clock(analyze_file(build_evtx(EVENTS, per_chunk))), without_clock(expected))

    def test_special_characters_are_kept(self) -> None:
        command = 'a "b" & <c> \'d\' ü 日本 😀'
        escaped = command.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        event = re.sub(r'(<Data Name="CommandLine">)[^<]*', lambda found: found[1] + escaped, EVENTS[0])
        self.assertIn(escaped, event)
        self.assertEqual(read_event_file(build_evtx([event])).events[0][0].command_line, command)

    def test_other_event_types_are_counted(self) -> None:
        other = EVENTS[0].replace("<EventID>1</EventID>", "<EventID>5</EventID>")
        security = EVENTS[0].replace("Microsoft-Windows-Sysmon", "Microsoft-Windows-Security-Auditing", 1)
        for unused in (other, security):
            file = read_event_file(build_evtx([unused, EVENTS[1]], per_chunk=1))
            self.assertEqual((len(file.events), file.unsupported, file.damaged), (1, 1, 0))

    def test_events_can_share_a_layout_with_a_skipped_event(self) -> None:
        other = EVENTS[0].replace("<EventID>1</EventID>", "<EventID>5</EventID>")
        file = read_event_file(build_evtx([other, EVENTS[0], EVENTS[1]]))
        self.assertEqual((len(file.events), file.unsupported, file.damaged), (2, 1, 0))

    def test_full_log_keeps_the_newest_events(self) -> None:
        data = build_evtx(EVENTS, per_chunk=10)
        # A full log continues at the top of the file, so the newest part can come first.
        header, chunks = data[:0x1000], [data[start:start + CHUNK] for start in range(0x1000, len(data), CHUNK)]
        for order in (chunks, [chunks[2], chunks[0], chunks[1]]):
            with patch("engine.ingestion.event_file.MAX_FILE_EVENTS", 15):
                file = read_event_file(header + b"".join(order))
            self.assertEqual(record_numbers(file), list(range(13, 28)))
            self.assertTrue(file.older_not_read)
        self.assertFalse(read_event_file(data).older_not_read)

    def test_events_from_before_the_log_was_cleared_are_left_out(self) -> None:
        data = bytearray(build_evtx(EVENTS, per_chunk=10))
        data[0x2A:0x2C] = (1).to_bytes(2, "little")
        self.assertEqual(record_numbers(read_event_file(bytes(data))), list(range(1, 11)))
        # Windows updates the count late, so it is not used for a file copied while in use.
        data[0x78] = 1
        self.assertEqual(len(read_event_file(bytes(data)).events), len(EVENTS))

    def test_size_limit(self) -> None:
        with patch("engine.ingestion.event_file.MAX_FILE_BYTES", 100):
            self.assertEqual(len(read_event_file(build_evtx(EVENTS)).events), len(EVENTS))
        with patch("engine.ingestion.event_file.MAX_EVTX_BYTES", 100), self.assertRaises(EventFileError) as caught:
            read_event_file(build_evtx(EVENTS))
        self.assertEqual(caught.exception.code, "too_large")


class DamagedEvtxTests(unittest.TestCase):
    def test_damaged_event_does_not_hide_the_next_one(self) -> None:
        data = build_evtx(EVENTS)
        second = data.index(b"**\0\0", data.index(b"**\0\0") + 4)
        for name, position, value in (("size", second + 4, b"\xff\xff\xff\xff"), ("content", second + 0x18, b"\xff" * 8)):
            with self.subTest(name=name):
                file = read_event_file(data[:position] + value + data[position + len(value):])
                self.assertEqual((len(file.events), file.damaged), (len(EVENTS) - 1, 1))

    def test_cut_off_file_keeps_the_complete_events(self) -> None:
        data = build_evtx(EVENTS)
        last = data.rindex(b"**\0\0")
        file = read_event_file(data[:last + 100])
        self.assertEqual((len(file.events), file.damaged), (len(EVENTS) - 1, 1))

    def test_random_damage_never_stops_the_reader(self) -> None:
        data, chance = build_evtx(EVENTS), random.Random(7)
        used = [position for position, value in enumerate(data) if value]
        started = time.monotonic()
        for _ in range(150):
            damaged = bytearray(data)
            for position in chance.sample(used, 12):
                damaged[position] = chance.randrange(256)
            try:
                read_event_file(bytes(damaged))
            except EventFileError:
                pass
        self.assertLess(time.monotonic() - started, 60)

    def test_value_repeated_inside_itself_is_stopped(self) -> None:
        with patch("engine.ingestion.evtx_file._MAX_XML_LENGTH", 500):
            self.assertEqual(set(read_evtx_events(build_evtx(EVENTS))), {""})


@unittest.skipUnless(os.name == "nt", "wevtutil exists only on Windows")
class RealWindowsFileTests(unittest.TestCase):
    def test_website_command_saves_a_file_the_engine_reads(self) -> None:
        # Sysmon is not installed on the test computers, so this uses the System log.
        page = Path("src/components/app/FileAnalyzer.tsx").read_text(encoding="utf-8")
        command = re.search(r'const EXPORT_COMMAND = "([^"]+)";', page)[1]
        command = command.replace("Microsoft-Windows-Sysmon/Operational", "System")
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(command, shell=True, cwd=folder, check=True, capture_output=True)
            path = Path(folder) / "sysmon.evtx"
            with patch("engine.ingestion.evtx_file.SUPPORTED_EVENT_IDS", AnyEventId()):
                ours = list(read_evtx_events(path.read_bytes()))
            windows = subprocess.run(
                ["wevtutil", "qe", str(path), "/lf:true", "/f:xml", "/e:Events"], check=True, capture_output=True,
            ).stdout.decode("utf-8", errors="replace")
        number = f"{{{EVENT_NAMESPACE}}}System/{{{EVENT_NAMESPACE}}}EventRecordID"
        self.assertGreater(len(ours), 0)
        self.assertNotIn("", ours)
        self.assertEqual(
            sorted(ElementTree.fromstring(xml).findtext(number) for xml in ours),
            sorted(re.findall(r"<EventRecordID>(\d+)</EventRecordID>", windows)),
        )


if __name__ == "__main__":
    unittest.main()
