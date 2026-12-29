import argparse
import os
import time
from collections.abc import Callable
from pathlib import Path

from engine.demo import create_demo_database, run_demo
from engine.detection.engine import detect
from engine.ingestion.sysmon import normalize_sysmon_event
from engine.ingestion.sysmon_xml import SysmonXmlError, UnsupportedEventError, parse_sysmon_xml
from engine.ingestion.windows_event_log import (
    SYSMON_CHANNEL,
    WindowsEventLogError,
    MAX_EVENTS,
    collect_recent_sysmon_events as collect_recent_sysmon_process_events,
    read_log_range,
)
from engine.models.detection import Detection
from engine.models.event import SecurityEvent
from engine.start import StartError, check_ports, run_all, wait_for_stop
from engine.storage.sqlite import SQLiteStorage, StorageError
from engine.watch import Cleanup, SysmonWatch


DEFAULT_KEEP_DAYS = 30


def _positive_interval(value: str) -> float:
    try:
        interval = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("interval must be a number greater than zero") from error
    if interval <= 0:
        raise argparse.ArgumentTypeError("interval must be greater than zero")
    return interval


def _keep_days(value: str) -> int:
    try:
        days = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("days must be a whole number") from error
    if not 0 <= days <= 3650:
        raise argparse.ArgumentTypeError("days must be between 0 and 3650. 0 keeps everything")
    return days


def _print_event(event: SecurityEvent, detections: list[Detection]) -> int:
    if not detections:
        if event.category == "network_connection":
            source = _network_endpoint(event.source_ip, event.source_port)
            destination = _network_endpoint(event.destination_ip, event.destination_port)
            print(f"[OK] {event.host or 'unknown host'} | NETWORK | {event.process or 'unknown process'} | {source} -> {destination}")
        elif target := event.file_path or event.registry_key or event.dns_query or event.target_process:
            kind = event.category.split("_")[0].upper()
            print(f"[OK] {event.host or 'unknown host'} | {kind} | {event.process or 'unknown process'} | {target}")
        else:
            print(f"[OK] {event.host or 'unknown host'} | PROCESS | {event.process or 'unknown process'}")
        return 0

    for detection in detections:
        print(f"[{detection.severity.value.upper()}] {detection.title}")
        print(f"Rule: {detection.rule_id}")
        print(f"Host: {event.host or 'unknown'}")
        print(f"Process: {event.process or 'unknown'}")
        print(f"Risk: {detection.risk_score}/100")
        print(f"MITRE: {', '.join(detection.mitre_techniques) or 'none'}")
        print()
    return len(detections)


def _network_endpoint(address: str | None, port: int | None) -> str:
    return f"{address or 'unknown'}:{port}" if port is not None else address or "unknown"


def run_watch(
    interval: float, *, monitor: SysmonWatch | None = None, cleanup: Cleanup | None = None,
    check: Callable[[], None] | None = None, quiet: bool = False,
) -> tuple[int, int]:
    """Read new events until Ctrl+C. `quiet` leaves out ordinary events. `check` is called before each read."""

    watch = monitor or SysmonWatch()
    watch.resume()
    processed_count = 0
    detection_count = 0
    print("SiberAI Engine")
    print(f"Monitoring: {SYSMON_CHANNEL}")
    print("Event types: process start (1), network connection (3), remote thread (8), LSASS memory access (10), file created (11), registry value set (13), DNS query (22)")
    print("Status: watching for new events...")
    print("Press Ctrl+C to stop.")

    try:
        while True:
            if check:
                check()
            try:
                results = watch.poll()
                while watch.notices:
                    print(f"[NOTICE] {watch.notices.pop(0)}")
                for result in results:
                    processed_count += 1
                    if result.detections or not quiet:
                        detection_count += _print_event(result.event, result.detections)
                    if result.correlation and result.correlation.incident:
                        incident = result.correlation.incident
                        if result.correlation.created:
                            print(f"[INCIDENT] {incident.title}")
                            print(f"ID: {incident.incident_id}")
                            print(f"Severity: {incident.severity.value.upper()}")
                            print(f"Risk: {incident.risk_score}/100")
                            print(f"Events: {len(incident.event_ids)}")
                        elif result.correlation.event_attached and not quiet:
                            kind = result.event.category.split("_")[0].upper()
                            print(
                                f"[CORRELATED] {kind} | {result.event.process or 'unknown process'} | "
                                f"attached to {incident.incident_id}"
                            )
                    if result.analysis and (result.detections or not quiet):
                        analysis = result.analysis
                        print("[ANALYSIS]")
                        print(f"Verdict: {analysis.verdict.value.upper()}")
                        print(f"Confidence: {analysis.confidence:.2f}")
                        print(f"Severity: {analysis.severity.value.upper()}")
                        print(f"Risk: {analysis.risk_score}/100")
                        print(f"Reasons: {', '.join(item.value for item in analysis.reason_codes) or 'none'}")
                        print(f"Human review: {'required' if analysis.requires_human_review else 'not required'}")
            except (ValueError, SysmonXmlError, WindowsEventLogError, StorageError) as error:
                print(f"SiberAI watch error: {error}")
            else:
                if watch.has_more:
                    continue  # More events are waiting, so read them before pausing.
                try:
                    if cleanup and cleanup.step():
                        continue
                except StorageError as error:
                    print(f"SiberAI cleanup error: {error}")
                if cleanup and cleanup.deleted:
                    print(f"Deleted {cleanup.deleted} old event(s) that matched no rule.")
                    cleanup.deleted = 0
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\nStopped. Processed {processed_count} event(s); produced {detection_count} detection(s).")
    return processed_count, detection_count


def _watch_database(args: argparse.Namespace, *, check: Callable[[], None] | None = None) -> None:
    with SQLiteStorage(args.database) as storage:
        if args.keep_days:
            print(
                f"Events older than {args.keep_days} days are deleted, unless they matched a rule or belong to an "
                "incident. Use --keep-days 0 to keep everything."
            )
        run_watch(
            args.interval, monitor=SysmonWatch(storage=storage, batch_size=MAX_EVENTS),
            cleanup=Cleanup(storage, args.keep_days), check=check, quiet=check is not None,
        )


def _start(args: argparse.Namespace) -> None:
    check_ports()  # Before the demo database, which another copy may be using.
    if args.demo:
        database, _ = create_demo_database(Path(args.database) if args.database else None)
        print("This is a demo with a simulated attack. It does not watch this computer.")
        run_all(database, wait_for_stop)
        return
    if os.name != "nt":
        raise StartError("Watching a computer needs Windows. To try the console here, add --demo.")
    read_log_range()  # Fail now, not after preparing the console, when the log cannot be read.
    run_all(Path(args.database), lambda check: _watch_database(args, check=check))


def main() -> int:
    parser = argparse.ArgumentParser(description="Run SiberAI against recent supported local Sysmon events.")
    parser.add_argument("--count", type=int, default=10, help="Recent events to inspect (1-100; default: 10)")
    parser.add_argument("--start", action="store_true", help="Watch this computer and open the console, together")
    parser.add_argument("--watch", action="store_true", help="Watch for new supported Sysmon events")
    parser.add_argument("--interval", type=_positive_interval, default=1.0, help="Watch polling interval in seconds (default: 1)")
    parser.add_argument("--recent", action="store_true", help="Show recent persisted detections")
    parser.add_argument("--demo", action="store_true", help="Replay a simulated attack. Works on any system")
    parser.add_argument("--database", help="SQLite database path (default: data/siberai.db, or data/demo.db with --demo)")
    parser.add_argument(
        "--keep-days", type=_keep_days, default=DEFAULT_KEEP_DAYS,
        help=f"With --start or --watch, days to keep events that matched no rule (default: {DEFAULT_KEEP_DAYS}). 0 keeps everything",
    )
    args = parser.parse_args()

    if args.start:
        if not args.demo:
            args.database = args.database or "data/siberai.db"
        try:
            _start(args)
        except (OSError, ValueError, StartError, WindowsEventLogError, StorageError) as error:
            parser.exit(1, f"SiberAI could not run: {error}\n")
        except KeyboardInterrupt:
            print("\nStopped.")
        return 0

    if args.demo:
        try:
            run_demo(Path(args.database) if args.database else None)
        except (OSError, StorageError) as error:
            parser.exit(1, f"SiberAI demo error: {error}\n")
        return 0
    args.database = args.database or "data/siberai.db"

    if args.recent:
        try:
            with SQLiteStorage(args.database) as storage:
                detections = storage.recent_detections(args.count)
        except (ValueError, StorageError) as error:
            parser.exit(1, f"SiberAI storage error: {error}\n")
        if not detections:
            print("No persisted detections found.")
            return 0
        for detection in detections:
            timestamp = detection.event_timestamp.isoformat() if detection.event_timestamp else "unknown time"
            print(
                f"{timestamp} | [{detection.severity.value.upper()}] | "
                f"{detection.title} | {detection.host or 'unknown host'} | "
                f"{detection.risk_score}/100"
            )
        return 0

    if args.watch:
        try:
            _watch_database(args)
        except (ValueError, SysmonXmlError, WindowsEventLogError, StorageError) as error:
            parser.exit(1, f"SiberAI collector error: {error}\n")
        return 0

    try:
        xml_events = collect_recent_sysmon_process_events(args.count)
    except (ValueError, WindowsEventLogError) as error:
        parser.exit(1, f"SiberAI collector error: {error}\n")

    if not xml_events:
        print("No recent supported Sysmon events found.")
        return 0

    detection_count = 0
    processed_count = 0
    for xml in xml_events:
        try:
            event = normalize_sysmon_event(parse_sysmon_xml(xml))
        except UnsupportedEventError:
            continue
        except (ValueError, SysmonXmlError) as error:
            print(f"Skipped invalid Sysmon event: {error}")
            continue

        processed_count += 1
        detection_count += _print_event(event, detect(event))

    print(f"Processed {processed_count} event(s); produced {detection_count} detection(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
