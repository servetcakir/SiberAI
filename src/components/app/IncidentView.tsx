import Link from "next/link";
import { Panel, SeverityBadge, VerdictText } from "@/components/app/ConsoleParts";
import { IncidentSummary } from "@/components/app/IncidentSummary";
import { ProcessTree } from "@/components/app/ProcessTree";
import { describeEvent, formatDateTime, formatTime, readable, techniqueName, techniqueUrl } from "@/lib/console-format";
import type { ApiIncidentAnalysis, ApiIncidentDetail } from "@/types/siberai-api";

/** One incident with its process tree and timeline. Events from a visitor's file have no page to link to. */
export function IncidentView({ detail, analysis, linkEvents = true, actions, explanation }: {
  detail: ApiIncidentDetail;
  analysis: ApiIncidentAnalysis | null;
  linkEvents?: boolean;
  actions?: React.ReactNode;
  /** Shown under the summary. */
  explanation?: React.ReactNode;
}) {
  const detectionsByEvent = Map.groupBy(detail.detections, (item) => item.event_id);
  const first = detail.events[0];
  const last = detail.events[detail.events.length - 1];

  return (
    <>
      <header className="mt-5 border-b border-border pb-6">
        <SeverityBadge severity={detail.severity} />
        <h1 className="mt-3 max-w-4xl text-2xl font-semibold tracking-tight text-foreground sm:text-3xl">{detail.title}</h1>
        <dl className="mt-5 grid grid-cols-2 gap-x-8 gap-y-4 text-sm sm:flex sm:flex-wrap">
          <div><dt className="text-xs text-muted">Verdict</dt><dd className="mt-1 text-lg"><VerdictText verdict={detail.verdict} /></dd></div>
          <div><dt className="text-xs text-muted">Risk</dt><dd className="mt-1 text-lg tabular-nums text-foreground">{detail.risk_score}/100</dd></div>
          <div><dt className="text-xs text-muted">Host</dt><dd className="mt-1 text-lg text-foreground">{detail.host ?? "Unknown"}</dd></div>
          {first && (
            <div>
              <dt className="text-xs text-muted">Activity</dt>
              <dd className="mt-1 text-lg tabular-nums text-foreground">
                {formatDateTime(first.timestamp)}{last !== first && ` to ${formatTime(last.timestamp)}`}
              </dd>
            </div>
          )}
        </dl>
        {actions}
      </header>

      <div className="mt-6 grid gap-5 xl:grid-cols-[minmax(0,1.5fr)_minmax(320px,0.5fr)]">
        <div className="min-w-0 space-y-5">
          <IncidentSummary detail={detail}>{explanation}</IncidentSummary>
          <Panel title="Process tree" note="Which program started which. A red edge marks a process that triggered a rule.">
            <ProcessTree nodes={detail.process_tree} linkEvents={linkEvents} />
          </Panel>
          <Panel title="Timeline" note="Everything in this incident in the order it happened. Times are in UTC.">
            <ol className="divide-y divide-border">
              {detail.events.map((event) => (
                <li key={event.event_id} className="grid grid-cols-[4.5rem_minmax(0,1fr)] gap-x-3 px-4 py-3 text-sm">
                  <time dateTime={event.timestamp} className="tabular-nums text-muted">{formatTime(event.timestamp)}</time>
                  <div>
                    {linkEvents ? (
                      <Link href={`/app/security-events/${encodeURIComponent(event.event_id)}`} className="text-foreground [overflow-wrap:anywhere] hover:text-accent focus-visible:rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">
                        {describeEvent(event)}
                      </Link>
                    ) : (
                      <span className="text-foreground [overflow-wrap:anywhere]">{describeEvent(event)}</span>
                    )}
                    {detectionsByEvent.get(event.event_id)?.map((item) => (
                      <p key={item.detection_id} className="mt-1 text-xs text-muted">{item.title}</p>
                    ))}
                  </div>
                </li>
              ))}
            </ol>
          </Panel>
        </div>

        <aside className="space-y-5">
          {analysis ? (
            <>
              <Panel title="Why this verdict" note="Fixed rules decide the verdict. No machine learning is involved.">
                <ul className="list-disc space-y-1.5 py-4 pl-8 pr-4 text-sm text-foreground marker:text-muted">
                  {analysis.reason_codes.map((code) => <li key={code}>{readable(code)}</li>)}
                </ul>
                {analysis.requires_human_review && (
                  <p className="border-t border-border px-4 py-3 text-xs leading-5 text-muted">A person should review this before acting on it.</p>
                )}
              </Panel>
              <Panel title="Recommended actions">
                <ul className="list-disc space-y-1.5 py-4 pl-8 pr-4 text-sm text-foreground marker:text-muted">
                  {analysis.recommended_actions.map((code) => <li key={code}>{readable(code)}</li>)}
                </ul>
              </Panel>
              <Panel title="MITRE ATT&CK techniques">
                <ul className="space-y-2 px-4 py-4 text-sm">
                  {analysis.mitre_techniques.map((id) => (
                    <li key={id} className="flex gap-3">
                      <a href={techniqueUrl(id)} target="_blank" rel="noopener noreferrer" className="w-20 shrink-0 tabular-nums text-accent underline-offset-4 hover:underline focus-visible:rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">{id}</a>
                      <span className="text-muted">{techniqueName(id)}</span>
                    </li>
                  ))}
                </ul>
              </Panel>
            </>
          ) : (
            <Panel title="Analysis"><p className="px-4 py-4 text-sm text-muted">This incident has not been analyzed yet.</p></Panel>
          )}
        </aside>
      </div>
    </>
  );
}
