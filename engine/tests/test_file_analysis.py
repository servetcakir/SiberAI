import subprocess
import sys
import unittest
from unittest.mock import patch

from engine.api import responses
from engine.api.schemas import EventResponse, IncidentAnalysisResponse
from engine.demo import SNAPSHOT_START, demo_events, load_demo, sample_file_text
from engine.file_analysis import analyze_file
from engine.ingestion.event_file import EventFileError, read_event_file
from engine.ingestion.sysmon_xml import EVENT_NAMESPACE
from engine.storage.sqlite import SQLiteStorage

SAMPLE = sample_file_text()
EVENTS = demo_events(SNAPSHOT_START)
CLOCK_FIELDS = {"created_at", "updated_at"}


def without_clock(value):
    if isinstance(value, dict):
        return {key: without_clock(item) for key, item in value.items() if key not in CLOCK_FIELDS}
    return [without_clock(item) for item in value] if isinstance(value, list) else value


def as_file(events):
    return ("<Events>" + "".join(events) + "</Events>").encode()


class ReadEventFileTests(unittest.TestCase):
    def test_common_encodings_give_the_same_events(self) -> None:
        expected = [event.event_id for event, _ in read_event_file(SAMPLE.encode()).events]
        self.assertEqual(len(expected), len(EVENTS))
        for encoding in ("utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                events = read_event_file(SAMPLE.encode(encoding)).events
                self.assertEqual([event.event_id for event, _ in events], expected)

    def test_events_are_put_in_time_order(self) -> None:
        file = read_event_file(as_file(reversed(EVENTS)))
        self.assertEqual([record for _, record in file.events], list(range(1, len(EVENTS) + 1)))

    def test_damaged_and_other_events_are_counted(self) -> None:
        other = EVENTS[0].replace("<EventID>1</EventID>", "<EventID>5</EventID>")
        security = EVENTS[0].replace("Microsoft-Windows-Sysmon", "Microsoft-Windows-Security-Auditing", 1)
        cases = {
            "cut off": EVENTS[1][:200],
            "bad time": EVENTS[1].replace("2026-12-01", "yesterday"),
            "bad markup": EVENTS[1].replace("</Data>", "</Date>", 1),
            "forbidden character": EVENTS[1].replace("</Data>", "&#0;</Data>", 1),
        }
        for name, damaged in cases.items():
            with self.subTest(name=name):
                file = read_event_file(as_file([EVENTS[0], damaged, other, security, EVENTS[2]]))
                self.assertEqual((len(file.events), file.damaged, file.unsupported), (2, 1, 2))

    def test_file_that_ends_early_keeps_the_complete_events(self) -> None:
        file = read_event_file(SAMPLE.encode()[:-400])
        self.assertEqual(file.damaged, 1)
        self.assertGreater(len(file.events), 20)

    def test_namespace_can_be_on_the_outer_element(self) -> None:
        inner = [event.replace(f' xmlns="{EVENT_NAMESPACE}"', "", 1) for event in EVENTS]
        self.assertNotIn("xmlns", inner[0])
        text = f'<Events xmlns="{EVENT_NAMESPACE}">' + "".join(inner) + "</Events>"
        self.assertEqual(len(read_event_file(text.encode()).events), len(EVENTS))

    def test_repeated_event_is_read_once_but_repeated_numbers_are_kept(self) -> None:
        network = next(event for event in EVENTS if "<EventID>3</EventID>" in event)
        other_host = network.replace("PC-01", "PC-09")
        after_clearing = network.replace("2026-12-01", "2026-12-02")
        file = read_event_file(as_file([network, network, other_host, after_clearing]))
        self.assertEqual(len(file.events), 3)
        self.assertEqual(len({event.event_id for event, _ in file.events}), 3)

    def test_unusable_files_say_why(self) -> None:
        cases = {
            "no_events": [b"", b"hello", b"<Events></Events>", b"\x89PNG\r\n\x1a\n", bytes(range(256)),
                          b"ElfFile\x00", b"ElfFile\x00" + bytes(100_000)],
        }
        for code, files in cases.items():
            for data in files:
                with self.subTest(code=code, data=data[:10]), self.assertRaises(EventFileError) as caught:
                    read_event_file(data)
                self.assertEqual(caught.exception.code, code)

    def test_limits(self) -> None:
        for name, limit, code in (("MAX_FILE_BYTES", 100, "too_large"), ("MAX_FILE_EVENTS", 26, "too_many_events")):
            with (self.subTest(name=name), patch(f"engine.ingestion.event_file.{name}", limit),
                  self.assertRaises(EventFileError) as caught):
                read_event_file(SAMPLE.encode())
            self.assertEqual(caught.exception.code, code)
        with patch("engine.ingestion.event_file.MAX_FILE_EVENTS", 27):
            self.assertEqual(len(read_event_file(SAMPLE.encode()).events), 27)

    def test_entities_are_not_expanded(self) -> None:
        text = '<!DOCTYPE x [<!ENTITY a "aaaa">]><Events>' + EVENTS[0].replace("</Data>", "&a;</Data>", 1) + EVENTS[1] + "</Events>"
        file = read_event_file(text.encode())
        self.assertEqual((len(file.events), file.damaged), (1, 1))


class AnalyzeFileTests(unittest.TestCase):
    def test_result_is_the_same_as_the_api(self) -> None:
        result = analyze_file(SAMPLE.encode())
        with SQLiteStorage(":memory:") as storage:
            load_demo(storage, SNAPSHOT_START)
            self.assertEqual(result["summary"], responses.summary(storage).model_dump(mode="json"))
            incidents = sorted(storage.recent_incidents(), key=lambda item: item.risk_score, reverse=True)
            for item, incident in zip(result["incidents"], incidents, strict=True):
                detail = responses.incident_detail(storage, incident.incident_id).model_dump(mode="json")
                analysis = IncidentAnalysisResponse.model_validate(storage.get_analysis(incident.incident_id))
                self.assertEqual(without_clock(item["detail"]), without_clock(detail))
                self.assertEqual(without_clock(item["analysis"]), without_clock(analysis.model_dump(mode="json")))
        self.assertEqual(set(result["incidents"][0]["detail"]["events"][0]), set(EventResponse.model_fields))

    def test_progress_reaches_the_end(self) -> None:
        steps = []
        analyze_file(SAMPLE.encode(), lambda done, total: steps.append((done, total)))
        self.assertEqual((steps[0], steps[-1]), ((0, 27), (27, 27)))

    def test_long_file_with_more_incidents_than_are_shown(self) -> None:
        attack = next(event for event in EVENTS if "mshta" in event and "<EventID>1</EventID>" in event)
        guid = attack.split('"ProcessGuid">')[1].split("<")[0]
        events = [EVENTS[0].replace("-000000000001}", f"-{number:012d}}}") for number in range(1000, 2000)]
        events += [attack.replace(guid, f"{{AAAAAAAA-0000-0000-0000-{number:012d}}}") for number in range(105)]
        result = analyze_file(as_file(events))
        self.assertEqual(result["summary"]["events"], 1105)
        self.assertEqual((result["summary"]["open_incidents"], len(result["incidents"])), (105, 100))

    def test_harmless_file_has_no_incidents(self) -> None:
        result = analyze_file(as_file([EVENTS[0]]))
        self.assertEqual((result["incidents"], result["summary"]["detections"]), ([], 0))

    def test_only_the_standard_library_is_needed(self) -> None:
        code = "import engine.file_analysis, sys; print({'pydantic', 'fastapi', 'Evtx'} & set(sys.modules))"
        output = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
        self.assertEqual(output.strip(), "set()")


if __name__ == "__main__":
    unittest.main()
