import type { ApiIncident, ApiIncidentStatus, ApiSeverity } from "@/types/siberai-api";

export interface IncidentFilters {
  query: string;
  severity: ApiSeverity | "all";
  host: string;
  status: ApiIncidentStatus | "all";
}

export const SEVERITIES: ApiSeverity[] = ["critical", "high", "medium", "low"];
export const STATUSES: ApiIncidentStatus[] = ["open", "closed", "false_alarm"];
/** The list starts with the incidents that still need someone. */
export const START_FILTERS: IncidentFilters = { query: "", severity: "all", host: "all", status: "open" };
export const NO_FILTERS: IncidentFilters = { ...START_FILTERS, status: "all" };

/** Computers in the list. Windows computer names ignore case. */
export function hostsOf(incidents: ApiIncident[]) {
  const hosts = new Map(incidents.flatMap(({ host }) => (host ? [[host.toLowerCase(), host] as const] : [])));
  return [...hosts.values()].sort((a, b) => a.localeCompare(b));
}

export function filterIncidents<T extends ApiIncident>(incidents: T[], filters: IncidentFilters): T[] {
  const words = filters.query.toLowerCase().split(/\s+/).filter(Boolean);
  return incidents.filter((incident) => {
    const text = [incident.title, ...incident.rule_titles, incident.host ?? "", incident.incident_id].join(" ").toLowerCase();
    return words.every((word) => text.includes(word))
      && (filters.severity === "all" || incident.severity === filters.severity)
      && (filters.status === "all" || incident.status === filters.status)
      && (filters.host === "all" || incident.host?.toLowerCase() === filters.host.toLowerCase());
  });
}

export function filtersFromUrl(params: URLSearchParams): IncidentFilters {
  const severity = params.get("severity") as ApiSeverity;
  const status = params.get("status") as IncidentFilters["status"];
  return {
    query: params.get("q") ?? "",
    severity: SEVERITIES.includes(severity) ? severity : "all",
    host: params.get("host") ?? "all",
    status: status === "all" || STATUSES.includes(status) ? status : START_FILTERS.status,
  };
}

export function filtersToUrl(filters: IncidentFilters): string {
  const params = new URLSearchParams();
  if (filters.query) params.set("q", filters.query);
  if (filters.severity !== START_FILTERS.severity) params.set("severity", filters.severity);
  if (filters.host !== START_FILTERS.host) params.set("host", filters.host);
  if (filters.status !== START_FILTERS.status) params.set("status", filters.status);
  return params.size ? `?${params}` : "";
}
