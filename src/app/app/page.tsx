import Link from "next/link";
import { ConsolePage, EngineUnavailable, Panel, SeverityBadge } from "@/components/app/ConsoleParts";
import { OpenIncidentCount, OpenIncidents } from "@/components/app/IncidentExplorer";
import { formatDateTime } from "@/lib/console-format";
import { getIncidents, getSummary, isDemo, SiberAiApiError } from "@/lib/siberai-api";
import type { ApiSeverity } from "@/types/siberai-api";

export const dynamic = "force-dynamic";

const SEVERITIES: { key: ApiSeverity; bar: string }[] = [
  { key: "critical", bar: "bg-red-400" },
  { key: "high", bar: "bg-orange-400" },
  { key: "medium", bar: "bg-amber-400/80" },
  { key: "low", bar: "bg-sky-400/70" },
];

export default async function OverviewPage() {
  let data = null;
  try {
    const [summary, incidents] = await Promise.all([getSummary(), getIncidents(5)]);
    data = { summary, incidents };
  } catch (error) {
    if (!(error instanceof SiberAiApiError)) throw error;
  }
  if (!data) {
    return <ConsolePage title="Overview" description="What the engine has seen so far."><EngineUnavailable /></ConsolePage>;
  }

  const { summary, incidents } = data;
  const totals = [
    { label: "Open incidents", value: <OpenIncidentCount count={summary.open_incidents} incidents={incidents} demo={isDemo()} />, href: "/app/incidents" },
    { label: "Detections", value: summary.detections },
    { label: "Events", value: summary.events, href: "/app/security-events" },
    { label: "Hosts", value: summary.hosts },
  ];
  const highest = Math.max(1, ...Object.values(summary.detections_by_severity));

  return (
    <ConsolePage
      title="Overview"
      description={summary.last_event_at ? `Last event ${formatDateTime(summary.last_event_at)}` : "No events saved yet. Start the engine in watch mode to collect some."}
    >
      <dl className="grid grid-cols-2 divide-border rounded-lg border border-border bg-surface/20 sm:grid-cols-4 sm:divide-x">
        {totals.map((item) => (
          <div key={item.label} className="px-4 py-4">
            <dt className="text-xs text-muted">{item.label}</dt>
            <dd className="mt-1 text-2xl font-semibold tabular-nums text-foreground">
              {item.href ? (
                <Link href={item.href} className="hover:text-accent focus-visible:rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">{item.value}</Link>
              ) : item.value}
            </dd>
          </div>
        ))}
      </dl>

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1.5fr)_minmax(320px,0.5fr)]">
        <div className="min-w-0">
          <Panel title="Latest open incidents">
            <OpenIncidents incidents={incidents} demo={isDemo()} />
          </Panel>
        </div>
        <div className="space-y-5">
          <Panel title="Detections by severity">
            <dl className="space-y-3 px-4 py-4">
              {SEVERITIES.map(({ key, bar }) => {
                const count = summary.detections_by_severity[key];
                return (
                  <div key={key} className="grid grid-cols-[4rem_minmax(0,1fr)_2rem] items-center gap-3 text-sm">
                    <dt className="capitalize text-muted">{key}</dt>
                    <dd className="col-span-2 grid grid-cols-subgrid items-center">
                      <span aria-hidden="true" className="h-2 rounded-sm bg-surface">
                        <span className={`block h-full rounded-sm ${bar}`} style={{ width: `${(count / highest) * 100}%` }} />
                      </span>
                      <span className="text-right tabular-nums text-foreground">{count}</span>
                    </dd>
                  </div>
                );
              })}
            </dl>
          </Panel>
          <Panel title="Most triggered rules">
            {summary.top_rules.length ? (
              <ul className="divide-y divide-border">
                {summary.top_rules.map((rule) => (
                  <li key={rule.rule_id} className="flex items-start gap-3 px-4 py-3 text-sm">
                    <SeverityBadge severity={rule.severity} />
                    <span className="min-w-0 flex-1 text-foreground">{rule.title}</span>
                    <span className="tabular-nums text-muted">{rule.count}</span>
                  </li>
                ))}
              </ul>
            ) : <p className="px-4 py-8 text-sm text-muted">No rule has matched yet.</p>}
          </Panel>
        </div>
      </div>
    </ConsolePage>
  );
}
