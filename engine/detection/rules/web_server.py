from engine.detection.rules.common import detection, process_name, program_names
from engine.models.detection import Detection, Severity
from engine.models.event import SecurityEvent


_WEB_SERVERS = frozenset({"w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "tomcat8.exe", "tomcat9.exe", "tomcat10.exe"})
_COMMAND_TOOLS = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "whoami.exe", "net.exe", "net1.exe",
    "ipconfig.exe", "systeminfo.exe", "tasklist.exe", "certutil.exe", "bitsadmin.exe",
})


def detect_web_server_command(event: SecurityEvent) -> Detection | None:
    if process_name(event.parent_process) not in _WEB_SERVERS or program_names(event).isdisjoint(_COMMAND_TOOLS):
        return None
    return detection(
        event, "DET-WEB-001", "Web server started a command tool", Severity.HIGH, 84,
        "A web server started a command tool. Attackers do this through a page they planted. Some web apps do it too.",
        ["T1505.003", "T1059"], ("process", "parent_process", "command_line", "user"),
    )
