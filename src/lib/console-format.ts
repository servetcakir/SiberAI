import type { ApiSeverity, ApiVerdict } from "@/types/siberai-api";

export const SEVERITY_STYLES: Record<ApiSeverity, string> = {
  critical: "border-red-400/20 bg-red-400/10 text-red-300",
  high: "border-orange-400/20 bg-orange-400/10 text-orange-300",
  medium: "border-amber-400/20 bg-amber-400/10 text-amber-300",
  low: "border-sky-400/20 bg-sky-400/10 text-sky-300",
};

export const VERDICTS: Record<ApiVerdict, { label: string; style: string }> = {
  malicious: { label: "Malicious", style: "text-red-300" },
  likely_malicious: { label: "Likely malicious", style: "text-orange-300" },
  suspicious: { label: "Suspicious", style: "text-amber-300" },
  benign: { label: "Benign", style: "text-emerald-300" },
};

const TECHNIQUES: Record<string, string> = {
  "T1003.001": "LSASS memory",
  "T1036.003": "Renamed system tools",
  "T1053.005": "Scheduled task",
  "T1059": "Command and script interpreter",
  "T1059.001": "PowerShell",
  "T1070.001": "Clear Windows event logs",
  "T1105": "Tool transfer",
  "T1140": "Decode hidden files",
  "T1204.002": "User opened a malicious file",
  "T1218.005": "Mshta",
  "T1218.011": "Rundll32",
  "T1490": "Prevent system recovery",
  "T1547.001": "Registry Run keys",
  "T1562.001": "Turn off security tools",
};

export function techniqueName(id: string) {
  return TECHNIQUES[id];
}

export function techniqueUrl(id: string) {
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}

/** Turn an engine code such as "encoded_powershell" into readable text. */
export function readable(code: string) {
  const text = code.replaceAll("_", " ").replace("powershell", "PowerShell").replace("lolbin", "built-in tool");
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
