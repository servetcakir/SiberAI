"use client";

import { useState, useTransition } from "react";
import { saveIncidentStatus } from "@/app/app/incidents/actions";
import { BUTTON } from "@/components/app/ConsoleParts";
import { STATUS_LABELS } from "@/lib/console-format";
import { markDemoIncident, useDemoMarks } from "@/lib/demo-marks";
import { buildReport, type ReportIncident } from "@/lib/report";
import type { ApiIncidentStatus } from "@/types/siberai-api";

function downloadReport(options: Omit<Parameters<typeof buildReport>[0], "createdAt">) {
  const createdAt = new Date();
  const url = URL.createObjectURL(new Blob([buildReport({ ...options, createdAt })], { type: "text/html" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `siberai-report-${createdAt.toISOString().slice(0, 19).replaceAll(":", "-")}.html`;
  link.click();
  // Some browsers start the download a moment later.
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function ReportButton(report: Parameters<typeof downloadReport>[0]) {
  return <button type="button" onClick={() => downloadReport(report)} className={BUTTON}>Download report</button>;
}

/** Shows what a person decided about an incident, and lets them change it or save a report. */
export function IncidentActions({ incident, onStatus, busy = false, failed = false, note }: {
  incident: ReportIncident;
  onStatus: (status: ApiIncidentStatus) => void;
  busy?: boolean;
  failed?: boolean;
  note?: string;
}) {
  const { status, title } = incident.detail;
  const choices: { status: ApiIncidentStatus; label: string }[] = status === "open"
    ? [{ status: "closed", label: "Close incident" }, { status: "false_alarm", label: "Mark as false alarm" }]
    : [{ status: "open", label: "Reopen" }];

  return (
    <div className="mt-6">
      <div className="flex flex-wrap items-center gap-3">
        <p role="status" className="mr-1 text-sm text-muted">Status: <span className="font-medium text-foreground">{STATUS_LABELS[status]}</span></p>
        {choices.map((choice) => (
          <button key={choice.status} type="button" disabled={busy} onClick={() => onStatus(choice.status)} className={BUTTON}>{choice.label}</button>
        ))}
        <ReportButton title={title} incidents={[incident]} />
      </div>
      {failed && <p role="alert" className="mt-3 text-sm text-red-300">The change was not saved. Check that the engine API is running on this computer, then try again.</p>}
      {note && <p className="mt-3 text-xs text-muted">{note}</p>}
    </div>
  );
}

/** The console saves the decision through the engine API. The demo keeps it in the browser. */
export function ConsoleIncidentActions({ detail, analysis, demo }: ReportIncident & { demo: boolean }) {
  const marks = useDemoMarks(demo);
  const [busy, startSaving] = useTransition();
  const [failed, setFailed] = useState(false);

  function change(status: ApiIncidentStatus) {
    if (demo) {
      markDemoIncident(detail.incident_id, status);
      return;
    }
    startSaving(async () => {
      // The request itself fails when the dashboard was stopped.
      const saved = await saveIncidentStatus(detail.incident_id, status).catch(() => false);
      startSaving(() => setFailed(!saved));
    });
  }

  return (
    <IncidentActions
      incident={{ detail: { ...detail, status: marks[detail.incident_id] ?? detail.status }, analysis }}
      onStatus={change}
      busy={busy}
      failed={failed}
      note={demo ? "This is a demo, so your changes stay in this browser tab." : undefined}
    />
  );
}
