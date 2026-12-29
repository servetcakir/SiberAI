from collections.abc import Callable

from engine.detection.rules.activity import (
    detect_defender_registry_switch,
    detect_logging_registry_change,
    detect_logon_script_value,
    detect_office_program_file,
    detect_remotely_copied_program,
    detect_run_value,
    detect_script_tool_lookup,
    detect_service_script_value,
    detect_startup_folder_file,
)
from engine.detection.rules.attack_tools import detect_attack_tool
from engine.detection.rules.credentials import (
    detect_comsvcs_memory_dump,
    detect_credential_tool_command,
    detect_lsass_memory_dump,
    detect_password_store_copy,
)
from engine.detection.rules.defense_evasion import (
    detect_defender_impairment,
    detect_event_log_clearing,
    detect_logging_impairment,
    detect_renamed_tool,
)
from engine.detection.rules.impact import detect_recovery_removal
from engine.detection.rules.office import detect_office_shell
from engine.detection.rules.persistence import (
    detect_registry_run_key,
    detect_remote_system_task,
    detect_scheduled_code,
    detect_scheduled_task,
    detect_service_command,
)
from engine.detection.rules.lolbins import (
    detect_bitsadmin,
    detect_certutil,
    detect_foreign_code_loader,
    detect_help_file_command,
    detect_mshta,
    detect_rundll32,
)
from engine.detection.rules.powershell import (
    detect_download_and_run,
    detect_encoded_command,
    detect_suspicious_options,
    detect_unpacked_code,
)
from engine.detection.rules.process_access import detect_code_injection, detect_lsass_memory_read
from engine.detection.rules.uac import (
    detect_elevated_program_command,
    detect_extract_to_windows,
    detect_fake_windows_folder,
    detect_moved_windows_folder,
    detect_redirected_command,
    detect_uac_turned_off,
)
from engine.detection.rules.web_server import detect_web_server_command
from engine.models.detection import Detection
from engine.models.event import (
    DNS_QUERY,
    FILE_CREATION,
    PROCESS_ACCESS,
    REGISTRY_CHANGE,
    REMOTE_THREAD,
    SecurityEvent,
)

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
    detect_password_store_copy,
    detect_credential_tool_command,
    detect_attack_tool,
    detect_logging_impairment,
    detect_bitsadmin,
    detect_foreign_code_loader,
    detect_help_file_command,
    detect_unpacked_code,
    detect_scheduled_code,
    detect_service_command,
    detect_remote_system_task,
    detect_web_server_command,
    detect_fake_windows_folder,
    detect_elevated_program_command,
    detect_extract_to_windows,
)

# Rules for what a program did after it started, by event category.
ACTIVITY_RULES: dict[str, tuple[Rule, ...]] = {
    FILE_CREATION: (
        detect_office_program_file,
        detect_startup_folder_file,
        detect_remotely_copied_program,
        detect_fake_windows_folder,
    ),
    REGISTRY_CHANGE: (
        detect_run_value,
        detect_defender_registry_switch,
        detect_logging_registry_change,
        detect_logon_script_value,
        detect_service_script_value,
        detect_uac_turned_off,
        detect_redirected_command,
        detect_moved_windows_folder,
    ),
    DNS_QUERY: (detect_script_tool_lookup,),
    REMOTE_THREAD: (detect_code_injection,),
    PROCESS_ACCESS: (detect_lsass_memory_read,),
}


def detect(event: SecurityEvent) -> list[Detection]:
    """Evaluate every rule registered for this kind of event."""

    rules = RULES if event.category in {"process_creation", "process_execution"} else ACTIVITY_RULES.get(event.category, ())
    return [detection for rule in rules if (detection := rule(event)) is not None]
