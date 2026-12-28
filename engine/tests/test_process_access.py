import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.sax.saxutils import escape

from engine.correlation.engine import correlate
from engine.detection.engine import detect
from engine.ingestion.event_file import read_event_file
from engine.ingestion.sysmon import normalize_sysmon_event
from engine.ingestion.sysmon_xml import EVENT_NAMESPACE, UnsupportedEventError, parse_sysmon_xml
from engine.ingestion.windows_event_log import supported_event_query
from engine.storage.sqlite import SQLiteStorage
from engine.watch import SysmonWatch


SYSTEM = r"C:\Windows\System32" + "\\"
LSASS = SYSTEM + "lsass.exe"
POWERSHELL = SYSTEM + r"WindowsPowerShell\v1.0\powershell.exe"
# Call paths, shortened from real events.
UNBACKED = rf"{SYSTEM}ntdll.dll+9c534|{SYSTEM}KERNELBASE.dll+2726e|UNKNOWN(000002EE319439BF)"
DOTNET = rf"{SYSTEM}ntdll.dll+9c534|{SYSTEM}KERNELBASE.dll+2726e|C:\Windows\assembly\System.ni.dll+2f8620|UNKNOWN(00007FFF7B7F936F)"
DUMP = rf"{SYSTEM}ntdll.dll+9c584|{SYSTEM}KERNELBASE.dll+1|{SYSTEM}dbgcore.DLL+6cd8|{SYSTEM}comsvcs.dll+1"
PLAIN = rf"{SYSTEM}ntdll.dll+9c534|{SYSTEM}KERNELBASE.dll+2726e|C:\Tools\monitor.exe+1f"


def event_xml(event_id, record_id=1, second=0, **fields):
    data = {"UtcTime": f"2026-12-01 12:00:{second:02}.000", **fields}
    items = "".join(f'<Data Name="{name}">{escape(str(value))}</Data>' for name, value in data.items())
    return (
        f'<Event xmlns="{EVENT_NAMESPACE}"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>{event_id}</EventID>'
        f"<EventRecordID>{record_id}</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        f"<Computer>PC</Computer></System><EventData>{items}</EventData></Event>"
    )


def access(source, rights="0x1410", trace=PLAIN, target=LSASS, **options):
    return event_xml(10, SourceProcessGUID="{S}", SourceProcessId=20, SourceImage=source, TargetProcessGUID="{T}",
                     TargetProcessId=624, TargetImage=target, GrantedAccess=rights, CallTrace=trace, **options)


def thread(source, target=SYSTEM + "notepad.exe", module="-", function="-", **options):
    return event_xml(8, SourceProcessGuid="{S}", SourceProcessId=20, SourceImage=source, TargetProcessGuid="{T}",
                     TargetProcessId=30, TargetImage=target, StartModule=module, StartFunction=function, **options)


def read(xml):
    return normalize_sysmon_event(parse_sysmon_xml(xml))


def rules(xml):
    return [item.rule_id for item in detect(read(xml))]


class ReadEventTests(unittest.TestCase):
    def test_source_is_the_acting_process(self) -> None:
        with SQLiteStorage(":memory:") as storage:
            for number, (xml, expected) in enumerate((
                (thread(POWERSHELL, module=SYSTEM + "KERNEL32.DLL", function="LoadLibraryA", record_id=1),
                 ("remote_thread", "notepad.exe", "KERNEL32.DLL!LoadLibraryA", None)),
                (access(POWERSHELL, record_id=2), ("process_access", "lsass.exe", None, "0x1410")),
            ), start=1):
                event = read(xml)
                storage.store_event(event)
                for item in (event, storage.get_event(f"sysmon:operational:{number}")):
                    with self.subTest(number=number):
                        self.assertEqual((item.process, item.process_guid, item.process_id), ("powershell.exe", "{S}", 20))
                        self.assertEqual((item.category, item.target_process, item.thread_start, item.access_rights), expected)
                self.assertNotIn("Image", event.raw)

    def test_only_access_that_reads_lsass_is_kept(self) -> None:
        for xml in (access(POWERSHELL, "0x1000"), access(POWERSHELL, "0x1400"), access(POWERSHELL, target=SYSTEM + "notepad.exe"),
                    access(POWERSHELL, target=r"C:\t\notlsass.exe")):
            with self.assertRaises(UnsupportedEventError):
                read(xml)
        with self.assertRaisesRegex(ValueError, "GrantedAccess"):
            read(access(POWERSHELL, "all"))

    def test_other_access_does_not_fill_a_file(self) -> None:
        text = access(POWERSHELL) + "".join(access(POWERSHELL, "0x1000", record_id=item) for item in range(2, 30))
        with patch("engine.ingestion.event_file.MAX_FILE_EVENTS", 5):
            file = read_event_file(text.encode())
        self.assertEqual((len(file.events), file.unsupported, file.damaged), (1, 28, 0))

    def test_watch_moves_past_other_access_without_a_warning(self) -> None:
        batch = [access(POWERSHELL, "0x1000", record_id=5), access(POWERSHELL, record_id=6)]
        watch = SysmonWatch(recent_collector=lambda **_: [], newer_collector=lambda *_, **__: batch)
        watch.establish_baseline()
        with self.assertNoLogs("engine.watch") if hasattr(self, "assertNoLogs") else self.subTest():
            self.assertEqual([item.record_id for item in watch.poll()], [6])
        self.assertEqual(watch.checkpoint, 6)


class RuleTests(unittest.TestCase):
    def test_code_injection(self) -> None:
        kernel = SYSTEM + "KERNEL32.DLL"
        for expected, xml in (
            ("DET-INJECT-002", thread(POWERSHELL, module=kernel, function="LoadLibraryA")),
            ("DET-INJECT-002", thread(POWERSHELL)),
            ("DET-INJECT-002", thread(SYSTEM + "wuauclt.exe", target="<unknown process>")),
            ("DET-INJECT-002", thread(SYSTEM + r"wbem\WmiPrvSE.exe")),
            ("DET-INJECT-002", thread(r"C:\Users\a\csrss.exe")),
            ("DET-INJECT-001", thread(r"C:\Program Files\Overlay\overlay.exe", module=kernel, function="LoadLibraryW")),
            ("DET-INJECT-001", thread(r"C:\t\a.exe", module=r"C:\t\a.dll", function="Start")),
        ):
            with self.subTest(xml=xml):
                self.assertEqual(rules(xml), [expected])

    def test_ordinary_threads_are_ignored(self) -> None:
        for xml in (
            thread(SYSTEM + "csrss.exe", module=SYSTEM + "KERNELBASE.dll", function="CtrlRoutine"),
            thread(SYSTEM + "dwm.exe", target=SYSTEM + "csrss.exe"),
            thread(r"C:\Tools\debugger.exe", module=SYSTEM + "ntdll.dll", function="DbgUiRemoteBreakin"),
            thread(r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"),
        ):
            with self.subTest(xml=xml):
                self.assertEqual(rules(xml), [])

    def test_missing_start_module_is_not_treated_as_injected_code(self) -> None:
        xml = event_xml(8, SourceImage=POWERSHELL, TargetImage=LSASS)
        self.assertEqual(rules(xml), ["DET-INJECT-001"])

    def test_lsass_memory_read(self) -> None:
        for expected, xml in (
            (["DET-CRED-006"], access(POWERSHELL, "0x1010", UNBACKED)),
            (["DET-CRED-006"], access(SYSTEM + "rundll32.exe", "0x1fffff", DUMP)),
            (["DET-CRED-006"], access(r"C:\Users\a\wininit.exe", "0x1fffff", DUMP)),
            # A real support tool from Azure looks like this. It must not open an incident.
            (["DET-CRED-005"], access(r"C:\WindowsAzure\CollectGuestLogs.exe", trace=DOTNET)),
            (["DET-CRED-005"], access(r"C:\Tools\monitor.exe")),
            (["DET-CRED-005"], access(r"C:\Tools\monitor.exe", trace="")),
            ([], access(SYSTEM + "wininit.exe", "0x1fffff")),
            ([], access(r"C:\Program Files\Windows Defender\MsMpEng.exe", "0x1fffff")),
        ):
            with self.subTest(xml=xml):
                self.assertEqual(rules(xml), expected)


class IncidentTests(unittest.TestCase):
    def test_access_joins_the_process_that_did_it(self) -> None:
        start = event_xml(1, 1, ProcessGuid="{S}", ProcessId=20, Image=POWERSHELL, CommandLine="powershell",
                          ParentProcessGuid="{E}", ParentImage=r"C:\Windows\explorer.exe")
        with SQLiteStorage(":memory:") as storage:
            for xml in (start, access(POWERSHELL, "0x1010", UNBACKED, record_id=2, second=5),
                        thread(POWERSHELL, record_id=3, second=6)):
                event = read(xml)
                storage.store_event(event)
                found = detect(event)
                for item in found:
                    storage.store_detection(item)
                result = correlate(event, found, storage)
            self.assertEqual(len(storage.recent_incidents()), 1)
            self.assertEqual(len(result.incident.event_ids), 3)


class QueryTests(unittest.TestCase):
    def test_website_command_uses_the_same_query(self) -> None:
        page = Path("src/components/app/FileAnalyzer.tsx").read_text(encoding="utf-8")
        command = re.search(r"const EXPORT_COMMAND =\s*String\.raw`([^`]+)`;", page)
        self.assertIsNotNone(command)
        self.assertIn(f'/q:"{supported_event_query()}"', command[1])
        # Command Prompt accepts at most 8,191 characters.
        self.assertLess(len(command[1]), 8000)

    @unittest.skipUnless(os.name == "nt", "wevtutil exists only on Windows")
    def test_windows_accepts_the_query(self) -> None:
        # Sysmon is not needed: any log checks whether Windows understands the query.
        for query in (supported_event_query(), supported_event_query(8421)):
            with self.subTest(query=query):
                result = subprocess.run(
                    ["wevtutil", "qe", "System", f"/q:{query}", "/c:1", "/f:xml"], capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(os.name == "nt", "Command Prompt exists only on Windows")
    def test_command_prompt_runs_the_website_command(self) -> None:
        page = Path("src/components/app/FileAnalyzer.tsx").read_text(encoding="utf-8")
        command = re.search(r"String\.raw`([^`]+)`;", page)[1].replace("Microsoft-Windows-Sysmon/Operational", "System")
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run(command, shell=True, cwd=folder, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((Path(folder) / "sysmon.xml").exists())


if __name__ == "__main__":
    unittest.main()
