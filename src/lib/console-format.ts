import type { ApiIncidentStatus, ApiSecurityEvent, ApiSeverity, ApiVerdict } from "@/types/siberai-api";

export const SEVERITY_STYLES: Record<ApiSeverity, string> = {
  critical: "border-red-400/20 bg-red-400/10 text-red-300",
  high: "border-orange-400/20 bg-orange-400/10 text-orange-300",
  medium: "border-amber-400/20 bg-amber-400/10 text-amber-300",
  low: "border-sky-400/20 bg-sky-400/10 text-sky-300",
};

export const STATUS_LABELS: Record<ApiIncidentStatus, string> = {
  open: "Open",
  closed: "Closed",
  false_alarm: "False alarm",
};

export const VERDICTS: Record<ApiVerdict, { label: string; style: string }> = {
  malicious: { label: "Malicious", style: "text-red-300" },
  likely_malicious: { label: "Likely malicious", style: "text-orange-300" },
  suspicious: { label: "Suspicious", style: "text-amber-300" },
  benign: { label: "Benign", style: "text-emerald-300" },
};

const TECHNIQUES: Record<string, string> = {
  "T1003": "Credential dumping",
  "T1003.001": "LSASS memory",
  "T1003.002": "Local password store (SAM)",
  "T1003.003": "Domain password database",
  "T1003.004": "LSA secrets",
  "T1021.002": "Windows shared folders",
  "T1027": "Hidden or packed code",
  "T1036.003": "Renamed system tools",
  "T1036.005": "Copied Windows name or location",
  "T1037.001": "Logon script",
  "T1053.005": "Scheduled task",
  "T1055": "Process injection",
  "T1055.001": "DLL injection",
  "T1059": "Command and script interpreter",
  "T1059.001": "PowerShell",
  "T1070.001": "Clear Windows event logs",
  "T1071.004": "DNS",
  "T1105": "Tool transfer",
  "T1140": "Decode hidden files",
  "T1197": "BITS jobs",
  "T1204.002": "User opened a malicious file",
  "T1218": "Trusted tools running other code",
  "T1218.001": "Help files",
  "T1218.005": "Mshta",
  "T1218.011": "Rundll32",
  "T1490": "Prevent system recovery",
  "T1505.003": "Web shell",
  "T1543.003": "Windows service",
  "T1547.001": "Registry Run keys",
  "T1548.002": "UAC bypass",
  "T1558": "Kerberos tickets",
  "T1562.001": "Turn off security tools",
  "T1562.002": "Turn off Windows logging",
  "T1570": "Copy tools between computers",
  "T1588.002": "Attack tools",
};

export function techniqueName(id: string) {
  return TECHNIQUES[id];
}

export function techniqueUrl(id: string) {
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}

const CATEGORIES: Record<string, string> = {
  process_creation: "Process started",
  process_execution: "Process started",
  network_connection: "Network connection",
  file_creation: "File created",
  registry_change: "Registry value set",
  dns_query: "DNS lookup",
  remote_thread: "Code started in another program",
  process_access: "Memory opened",
};

export function categoryName(category: string) {
  return CATEGORIES[category] ?? readable(category);
}

/** What happened, without the program that did it: "created C:\\a.exe". */
export function describeActivity(event: ApiSecurityEvent) {
  switch (event.category) {
    case "network_connection": {
      const address = event.destination_hostname ?? event.destination_ip ?? "an unknown address";
      return `connected to ${address}${event.destination_port === null ? "" : `:${event.destination_port}`}`;
    }
    case "file_creation":
      return `created ${event.file_path ?? "a file"}`;
    case "registry_change":
      return `set ${event.registry_key ?? "a registry value"}`;
    case "dns_query":
      return `looked up ${event.dns_query ?? "an unknown name"}`;
    case "remote_thread":
      return `started code in ${event.target_process ?? "an unknown program"}`;
    case "process_access":
      return `opened the memory of ${event.target_process ?? "an unknown program"}`;
    default:
      return "started";
  }
}

export function describeEvent(event: ApiSecurityEvent) {
  return `${event.process ?? "A process"} ${describeActivity(event)}`;
}

/** Turn an engine code such as "encoded_powershell" into readable text. */
export function readable(code: string) {
  const text = code.replaceAll("_", " ").replace("powershell", "PowerShell").replace("lolbin", "built-in tool").replace("office", "Office");
  return text[0].toUpperCase() + text.slice(1);
}

const TIME = new Intl.DateTimeFormat("en-GB", { timeStyle: "medium", timeZone: "UTC" });
const DATE_TIME = new Intl.DateTimeFormat("en-US", {
  month: "short", day: "numeric", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
  hourCycle: "h23", timeZone: "UTC", timeZoneName: "short",
});

export function formatTime(value: string) {
  return TIME.format(new Date(value));
}

export function formatDateTime(value: string) {
  return DATE_TIME.format(new Date(value));
}
