export type ApiSeverity = "low" | "medium" | "high" | "critical";

export interface ApiDetection {
  detection_id: string;
  event_id: string;
  rule_id: string;
  title: string;
  severity: ApiSeverity;
  risk_score: number;
  description: string;
  mitre_techniques: string[];
  evidence: Record<string, unknown>;
  created_at: string;
  event_timestamp: string | null;
  host: string | null;
  process: string | null;
}

export interface ApiSecurityEvent {
  event_id: string;
  record_id: number | null;
  timestamp: string;
  source_type: string;
  category: string;
  host: string | null;
  user: string | null;
  process: string | null;
  parent_process: string | null;
  command_line: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  process_guid: string | null;
  process_id: number | null;
  source_port: number | null;
  destination_port: number | null;
  protocol: string | null;
  initiated: boolean | null;
  source_hostname: string | null;
  destination_hostname: string | null;
  parent_process_guid: string | null;
  original_file_name: string | null;
  file_path: string | null;
  registry_key: string | null;
  registry_value: string | null;
  dns_query: string | null;
  dns_answer: string | null;
  target_process: string | null;
  thread_start: string | null;
  access_rights: string | null;
}

export interface ApiSecurityEventDetail extends ApiSecurityEvent {
  raw: Record<string, unknown> | null;
  detections: ApiDetection[];
}

export interface SecurityEventListItem extends ApiSecurityEvent {
  detections: ApiDetection[];
}

export type ApiVerdict = "benign" | "suspicious" | "likely_malicious" | "malicious";

export type ApiIncidentStatus = "open" | "closed" | "false_alarm";

export interface ApiIncident {
  incident_id: string;
  title: string;
  status: ApiIncidentStatus;
  severity: ApiSeverity;
  risk_score: number;
  host: string | null;
  process_guid: string | null;
  primary_event_id: string;
  created_at: string;
  updated_at: string;
  event_count: number;
  detection_count: number;
  /** Every rule that matched, for searching. */
  rule_titles: string[];
  verdict: ApiVerdict | null;
}

export interface ApiProcessNode {
  process_guid: string;
  depth: number;
  process: string | null;
  in_incident: boolean;
  event_id: string | null;
  timestamp: string | null;
  command_line: string | null;
  detections: ApiDetection[];
  connections: ApiSecurityEvent[];
  activity: ApiSecurityEvent[];
}

export interface ApiIncidentDetail extends ApiIncident {
  events: ApiSecurityEvent[];
  detections: ApiDetection[];
  process_tree: ApiProcessNode[];
}

export interface ApiIncidentAnalysis {
  verdict: ApiVerdict;
  confidence: number;
  reason_codes: string[];
  mitre_techniques: string[];
  recommended_actions: string[];
  requires_human_review: boolean;
  engine_version: string;
}

export interface ApiSummary {
  events: number;
  detections: number;
  open_incidents: number;
  hosts: number;
  last_event_at: string | null;
  detections_by_severity: Record<ApiSeverity, number>;
  top_rules: { rule_id: string; title: string; severity: ApiSeverity; count: number }[];
}

/** What the engine returns for a visitor's file. It runs in the browser, not behind the API. */
export interface FileAnalysis {
  summary: ApiSummary;
  first_event_at: string;
  damaged: number;
  unsupported: number;
  /** True when a full .evtx log had more events than the engine reads at once. */
  older_not_read: boolean;
  incidents: { detail: ApiIncidentDetail; analysis: ApiIncidentAnalysis }[];
}
