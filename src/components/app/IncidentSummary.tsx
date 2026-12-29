import { Panel } from "@/components/app/ConsoleParts";
import { describeOthers, summarizeIncident } from "@/lib/incident-summary";
import type { ApiIncidentDetail } from "@/types/siberai-api";

/** The incident in plain words. Fixed sentences, so it works for a visitor's file too. */
export function IncidentSummary({ detail, children }: { detail: ApiIncidentDetail; children?: React.ReactNode }) {
  const summary = summarizeIncident(detail);
  return (
    <Panel title="What happened" note="SiberAI wrote this from the log with fixed sentences, without AI.">
      <div className="space-y-4 px-4 py-4 text-sm leading-6">
        <ol className="list-decimal space-y-2 pl-5 text-foreground marker:text-muted">
          {summary.steps.map((step) => <li key={step} className="pl-1 [overflow-wrap:anywhere]">{step}</li>)}
        </ol>
        {summary.others.length > 0 && (
          <p className="text-muted [overflow-wrap:anywhere]">Also ran, without matching a rule: {describeOthers(summary)}</p>
        )}
        <div>
          <h3 className="font-medium text-foreground">Why it matters</h3>
          {summary.why.map((reason) => <p key={reason} className="mt-1 text-muted">{reason}</p>)}
        </div>
      </div>
      {children}
    </Panel>
  );
}
