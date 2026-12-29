"use client";

import { useSyncExternalStore } from "react";
import { STATUS_LABELS } from "@/lib/console-format";
import type { ApiIncidentStatus } from "@/types/siberai-api";

type Marks = Record<string, ApiIncidentStatus>;

const KEY = "siberai-demo-marks";
const NONE: Marks = {};
const listeners = new Set<() => void>();
let marks: Marks | null = null;

function read(): Marks {
  if (marks) return marks;
  marks = NONE;
  try {
    const saved: unknown = JSON.parse(sessionStorage.getItem(KEY) ?? "{}");
    if (saved && typeof saved === "object") {
      marks = Object.fromEntries(Object.entries(saved).filter(([, status]) => Object.hasOwn(STATUS_LABELS, status)));
    }
  } catch {
    // Storage is blocked or damaged. Marks still work until the page is reloaded.
  }
  return marks;
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function markDemoIncident(incidentId: string, status: ApiIncidentStatus) {
  marks = { ...read(), [incidentId]: status };
  try {
    sessionStorage.setItem(KEY, JSON.stringify(marks));
  } catch {
    // See above.
  }
  listeners.forEach((listener) => listener());
}

/** The website has no engine to save to, so a visitor's marks stay in their own browser tab. */
export function useDemoMarks(demo: boolean): Marks {
  return useSyncExternalStore(subscribe, demo ? read : () => NONE, () => NONE);
}
