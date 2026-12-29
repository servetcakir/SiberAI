import Link from "next/link";
import { SeverityBadge, VerdictText } from "@/components/app/ConsoleParts";
import snapshot from "@/lib/demo-snapshot.json";
import type { ApiDetection, ApiIncidentDetail } from "@/types/siberai-api";

const SEVERITY_ORDER = ["low", "medium", "high", "critical"];

function strongest(detections: ApiDetection[]): ApiDetection | undefined {
  return detections.toSorted(
    (a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity) || b.risk_score - a.risk_score,
  )[0];
}

/** The engine's own output for the simulated attack, so it changes when the engine does. */
export function IncidentPreview() {
  const incident = snapshot.incidents[0].detail as unknown as ApiIncidentDetail;
  return (
    <figure className="min-w-0">
      <div className="rounded-lg border border-border bg-[#0a1019]">
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1 border-b border-border px-4 py-3.5 text-sm sm:px-5">
          <p className="font-medium text-foreground">One attack, one incident</p>
          <p className="tabular-nums text-muted">
            <VerdictText verdict={incident.verdict} />, risk {incident.risk_score}/100
          </p>
        </div>
        <ol className="px-4 py-3 [--step:0.75rem] sm:px-5 sm:[--step:1.25rem]">
          {incident.process_tree.map((node) => {
            const detection = strongest(node.detections);
            return (
              <li key={node.process_guid} className="flex">
                {Array.from({ length: node.depth }, (_, level) => (
                  <span key={level} aria-hidden="true" className="w-[var(--step)] shrink-0 border-l border-border" />
                ))}
                <div className={`min-w-0 flex-1 border-l-2 py-1.5 pl-3 ${detection ? "border-red-400/70" : "border-border"}`}>
                  <span className="sr-only">Level {node.depth + 1}. </span>
                  <span className="font-mono text-[13px] text-foreground">{node.process}</span>
                  {detection && (
                    <span className="mt-1 flex items-start gap-2 text-xs leading-5 text-muted">
                      <SeverityBadge severity={detection.severity} />
                      {detection.title}
                    </span>
                  )}
                </div>
              </li>
            );
          })}
        </ol>
      </div>
      <figcaption className="mt-3 text-sm leading-6 text-muted">
        A simulated attack that starts with a Word document.{" "}
        <Link
          href={`/app/incidents/${encodeURIComponent(incident.incident_id)}`}
          className="text-accent underline underline-offset-4 hover:text-foreground focus-visible:rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
        >
          See the whole incident
        </Link>
      </figcaption>
    </figure>
  );
}
