import "server-only";

import demoSnapshot from "@/lib/demo-snapshot.json";
import type {
  ApiDetection,
  ApiIncident,
  ApiIncidentAnalysis,
  ApiIncidentDetail,
  ApiIncidentStatus,
  ApiSecurityEvent,
  ApiSecurityEventDetail,
  ApiSummary,
  SecurityEventListItem,
} from "@/types/siberai-api";

const API_REQUEST_TIMEOUT_MS = 5000;
/** The most the API returns at once. Open incidents come first. */
export const MAX_INCIDENTS = 200;

// Written by `python -m engine.demo`. It holds the engine's real output for a simulated attack.
const DEMO = demoSnapshot as unknown as {
  summary: ApiSummary;
  events: ApiSecurityEventDetail[];
  incidents: { detail: ApiIncidentDetail; analysis: ApiIncidentAnalysis }[];
};

/** Without an engine address, for example on the public website, the console shows the bundled demo. */
export function isDemo() {
  return !process.env.SIBERAI_API_URL;
}

function apiUrl() {
  return (process.env.SIBERAI_API_URL ?? "").replace(/\/$/, "");
}

function decodeId(id: string) {
  try {
    return decodeURIComponent(id);
  } catch {
    // Keep the original value; it will simply not be found.
    return id;
  }
}

async function orNull<T>(request: Promise<T>): Promise<T | null> {
  try {
    return await request;
  } catch (error) {
    if (error instanceof SiberAiApiError && error.status === 404) return null;
    throw error;
  }
}

function strongestFirst(detections: ApiDetection[]) {
  return [...detections].sort((a, b) => b.risk_score - a.risk_score);
}

export class SiberAiApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = "SiberAiApiError";
  }
}

function isAbortError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (error.name === "AbortError") return true;
  return "cause" in error && isAbortError(error.cause);
}

async function apiFetch<T>(path: string, change?: { method: "PATCH"; body: unknown }): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), API_REQUEST_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetch(`${apiUrl()}${path}`, {
      cache: "no-store",
      ...(change && {
        method: change.method,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(change.body),
      }),
      signal: controller.signal,
    });
  } catch (error) {
    // Next.js cancels in-flight Server Component work when a client navigation
    // supersedes it. Let that cancellation reach the router so it can discard
    // the render instead of caching an incorrect API-unavailable result.
    if (isAbortError(error) && !controller.signal.aborted) throw error;
    throw new SiberAiApiError("The SiberAI engine API could not be reached.");
  } finally {
    clearTimeout(timeout);
  }

  if (!response.ok) {
    throw new SiberAiApiError(`SiberAI API request failed with status ${response.status}.`, response.status);
  }
  return response.json() as Promise<T>;
}

export async function getSecurityEvents(limit = 100): Promise<SecurityEventListItem[]> {
  const boundedLimit = Math.min(Math.max(limit, 1), 200);
  if (isDemo()) {
    return DEMO.events.slice(0, boundedLimit).map((event) => ({ ...event, detections: strongestFirst(event.detections) }));
  }
  const [events, detections] = await Promise.all([
    apiFetch<ApiSecurityEvent[]>(`/api/events?limit=${boundedLimit}`),
    apiFetch<ApiDetection[]>(`/api/detections?limit=${boundedLimit}`),
  ]);
  const detectionsByEvent = new Map<string, ApiDetection[]>();
  for (const detection of detections) {
    const existing = detectionsByEvent.get(detection.event_id) ?? [];
    existing.push(detection);
    detectionsByEvent.set(detection.event_id, existing);
  }
  return events.map((event) => ({ ...event, detections: strongestFirst(detectionsByEvent.get(event.event_id) ?? []) }));
}

export async function getSecurityEvent(eventId: string): Promise<ApiSecurityEventDetail | null> {
  const id = decodeId(eventId);
  const event = isDemo()
    ? (DEMO.events.find((item) => item.event_id === id) ?? null)
    : await orNull(apiFetch<ApiSecurityEventDetail>(`/api/events/${encodeURIComponent(id)}`));
  return event && { ...event, detections: strongestFirst(event.detections) };
}

export async function getSummary(): Promise<ApiSummary> {
  return isDemo() ? DEMO.summary : apiFetch<ApiSummary>("/api/summary");
}

export async function getIncidents(limit = MAX_INCIDENTS): Promise<ApiIncident[]> {
  return isDemo()
    ? DEMO.incidents.slice(0, limit).map((item) => item.detail)
    : apiFetch<ApiIncident[]>(`/api/incidents?limit=${limit}`);
}

export async function getIncident(
  incidentId: string,
): Promise<{ detail: ApiIncidentDetail; analysis: ApiIncidentAnalysis | null } | null> {
  const id = decodeId(incidentId);
  if (isDemo()) return DEMO.incidents.find((item) => item.detail.incident_id === id) ?? null;
  const path = `/api/incidents/${encodeURIComponent(id)}`;
  const [detail, analysis] = await Promise.all([
    orNull(apiFetch<ApiIncidentDetail>(path)),
    orNull(apiFetch<ApiIncidentAnalysis>(`${path}/analysis`)),
  ]);
  return detail && { detail, analysis };
}

export async function setIncidentStatus(incidentId: string, status: ApiIncidentStatus): Promise<void> {
  await apiFetch<ApiIncident>(`/api/incidents/${encodeURIComponent(incidentId)}`, { method: "PATCH", body: { status } });
}
