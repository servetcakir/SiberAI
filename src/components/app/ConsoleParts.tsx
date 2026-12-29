import Link from "next/link";
import { formatDateTime, SEVERITY_STYLES, STATUS_LABELS, VERDICTS } from "@/lib/console-format";
import type { ApiIncident, ApiSeverity, ApiVerdict } from "@/types/siberai-api";

export const BUTTON = "rounded-md border border-border px-4 py-2 text-sm font-medium text-foreground transition-colors hover:border-accent/40 hover:text-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent disabled:cursor-not-allowed disabled:opacity-50";
export const CONTROL_STYLES = "h-10 rounded-md border border-border bg-background px-3 text-sm text-foreground outline-none transition-colors placeholder:text-muted/70 focus:border-accent/60 focus:ring-2 focus:ring-accent/20";

export function ConsolePage({ title, description, children }: { title: string; description: string; children: React.ReactNode }) {
  return (
    <main className="mx-auto min-h-screen max-w-[1600px] px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
      <header className="mb-6 border-b border-border pb-6">
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">{title}</h1>
        <p className="mt-1 text-sm text-muted">{description}</p>
      </header>
      {children}
    </main>
  );
}

export function Panel({ title, note, children }: { title: string; note?: string; children: React.ReactNode }) {
  return (
    <section className="min-w-0 rounded-lg border border-border bg-surface/20">
      <div className="border-b border-border px-4 py-3.5">
        <h2 className="text-sm font-semibold text-foreground">{title}</h2>
        {note && <p className="mt-0.5 text-xs text-muted">{note}</p>}
      </div>
      {children}
    </section>
  );
}

export function Message({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="rounded-lg border border-border bg-surface/20 px-6 py-16 text-center">
      <h2 className="text-base font-semibold text-foreground">{title}</h2>
      <p className="mx-auto mt-2 max-w-md text-sm leading-6 text-muted">{children}</p>
    </section>
  );
}

export function EngineUnavailable() {
  return (
    <Message title="The engine is not reachable">
      Start the SiberAI API on this computer, then refresh the page. The README has the command.
    </Message>
  );
}

export function SeverityBadge({ severity }: { severity: ApiSeverity }) {
  return (
    <span className={`inline-flex shrink-0 rounded border px-2 py-0.5 text-xs font-medium capitalize ${SEVERITY_STYLES[severity]}`}>
      {severity}
    </span>
  );
}

export function VerdictText({ verdict }: { verdict: ApiVerdict | null }) {
  if (!verdict) return <span className="text-muted">Not analyzed</span>;
  return <span className={`font-medium ${VERDICTS[verdict].style}`}>{VERDICTS[verdict].label}</span>;
}

const INCIDENT_LINK = "text-left font-medium text-foreground after:absolute after:inset-0 hover:text-accent focus-visible:outline-none focus-visible:after:ring-2 focus-visible:after:ring-accent";

/** Each incident links to its page, or calls onOpen when it has no page of its own. */
export function IncidentList({ incidents, onOpen }: { incidents: ApiIncident[]; onOpen?: (incidentId: string) => void }) {
  return (
    <ul className="divide-y divide-border">
      {incidents.map((incident) => (
        <li key={incident.incident_id} className="relative flex flex-wrap items-center gap-x-6 gap-y-3 px-4 py-4 transition-colors hover:bg-surface/50">
          <div className="min-w-0 flex-1 basis-72">
            <div className="flex flex-wrap items-center gap-3">
              <SeverityBadge severity={incident.severity} />
              {onOpen ? (
                <button type="button" onClick={() => onOpen(incident.incident_id)} className={INCIDENT_LINK}>{incident.title}</button>
              ) : (
                <Link href={`/app/incidents/${encodeURIComponent(incident.incident_id)}`} className={INCIDENT_LINK}>{incident.title}</Link>
              )}
              {incident.status !== "open" && (
                <span className="rounded border border-border px-2 py-0.5 text-xs text-muted">{STATUS_LABELS[incident.status]}</span>
              )}
            </div>
            <p className="mt-2 text-xs text-muted">
              {incident.host ?? "Unknown host"}{!onOpen && `, updated ${formatDateTime(incident.updated_at)}`}
            </p>
          </div>
          <dl className="grid grid-cols-3 gap-x-6 text-sm">
            <div><dt className="text-xs text-muted">Verdict</dt><dd className="mt-1"><VerdictText verdict={incident.verdict} /></dd></div>
            <div><dt className="text-xs text-muted">Risk</dt><dd className="mt-1 tabular-nums text-foreground">{incident.risk_score}/100</dd></div>
            <div><dt className="text-xs text-muted">Events</dt><dd className="mt-1 tabular-nums text-foreground">{incident.event_count}</dd></div>
          </dl>
        </li>
      ))}
    </ul>
  );
}
