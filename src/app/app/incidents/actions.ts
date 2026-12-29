"use server";

import { revalidatePath } from "next/cache";
import { headers } from "next/headers";
import { STATUS_LABELS } from "@/lib/console-format";
import { isLocalRequest } from "@/lib/local-address";
import { isDemo, setIncidentStatus, SiberAiApiError } from "@/lib/siberai-api";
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
