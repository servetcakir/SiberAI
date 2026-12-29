"use server";

import { revalidatePath } from "next/cache";
import { headers } from "next/headers";
import { STATUS_LABELS } from "@/lib/console-format";
import { askClaude, claudeEnabled, type ExplanationResult } from "@/lib/claude";
import { incidentFacts } from "@/lib/incident-facts";
import { isLocalRequest } from "@/lib/local-address";
import { getIncident, isDemo, setIncidentStatus, SiberAiApiError } from "@/lib/siberai-api";
import type { ApiIncidentStatus } from "@/types/siberai-api";

/** Save a person's decision. Returns false when it was not saved.
 *
 * Next.js already refuses a request from another website. There is no sign-in yet, so this must stay local.
 */
export async function saveIncidentStatus(incidentId: string, status: ApiIncidentStatus): Promise<boolean> {
  // Anyone can call an action with any values, so the types above are not enough.
  if (typeof incidentId !== "string" || typeof status !== "string" || !Object.hasOwn(STATUS_LABELS, status)) return false;
  if (isDemo() || !isLocalRequest(await headers())) return false;
  try {
    await setIncidentStatus(incidentId, status);
  } catch (error) {
    if (!(error instanceof SiberAiApiError)) throw error;
    return false;
  }
  revalidatePath("/app", "layout");
  return true;
}

/** Send the facts of one incident to Claude, only if they are exactly what the person just read. */
export async function explainIncident(incidentId: string, approvedText: string): Promise<ExplanationResult> {
  if (typeof incidentId !== "string" || typeof approvedText !== "string") return { problem: "failed" };
  if (!claudeEnabled() || !isLocalRequest(await headers())) return { problem: "off" };
  let incident;
  try {
    incident = await getIncident(incidentId);
  } catch (error) {
    if (!(error instanceof SiberAiApiError)) throw error;
    return { problem: "engine" };
  }
  if (!incident) return { problem: "engine" };
  const facts = incidentFacts(incident.detail);
  return facts.text === approvedText ? askClaude(facts) : { problem: "changed" };
}
