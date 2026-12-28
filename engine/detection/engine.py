from collections.abc import Callable

from engine.detection.rules.activity import (
    detect_defender_registry_switch,
    detect_office_program_file,
    detect_run_value,
    detect_script_tool_lookup,
    detect_startup_folder_file,
)
from engine.detection.rules.credentials import detect_comsvcs_memory_dump, detect_lsass_memory_dump
from engine.detection.rules.defense_evasion import (
    detect_defender_impairment,
    detect_event_log_clearing,
    detect_renamed_tool,
)
from engine.detection.rules.impact import detect_recovery_removal
from engine.detection.rules.office import detect_office_shell
from engine.detection.rules.persistence import detect_registry_run_key, detect_scheduled_task
from engine.detection.rules.lolbins import detect_certutil, detect_mshta, detect_rundll32
from engine.detection.rules.powershell import detect_download_and_run, detect_encoded_command, detect_suspicious_options
from engine.models.detection import Detection
from engine.models.event import DNS_QUERY, FILE_CREATION, REGISTRY_CHANGE, SecurityEvent

Rule = Callable[[SecurityEvent], Detection | None]

# Explicit registration keeps rule order stable and reviewable.
RULES: tuple[Rule, ...] = (
    detect_encoded_command,
    detect_suspicious_options,
    detect_office_shell,
    detect_certutil,
    detect_mshta,
    detect_rundll32,
    detect_lsass_memory_dump,
    detect_scheduled_task,
    detect_registry_run_key,
    detect_defender_impairment,
    detect_download_and_run,
    detect_comsvcs_memory_dump,
    detect_event_log_clearing,
    detect_renamed_tool,
    detect_recovery_removal,
)

# Rules for what a program did after it started, by event category.
ACTIVITY_RULES: dict[str, tuple[Rule, ...]] = {
    FILE_CREATION: (detect_office_program_file, detect_startup_folder_file),
    REGISTRY_CHANGE: (detect_run_value, detect_defender_registry_switch),
    DNS_QUERY: (detect_script_tool_lookup,),
}


def detect(event: SecurityEvent) -> list[Detection]:
    """Evaluate every rule registered for this kind of event."""

    rules = RULES if event.category in {"process_creation", "process_execution"} else ACTIVITY_RULES.get(event.category, ())
    return [detection for rule in rules if (detection := rule(event)) is not None]
