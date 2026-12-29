import {
  describeEvent, formatDateTime, formatTime, readable, STATUS_LABELS, techniqueName, techniqueUrl, VERDICTS,
} from "./console-format.ts";
import { describeOthers, summarizeIncident } from "./incident-summary.ts";
import type { ApiIncidentAnalysis, ApiIncidentDetail, ApiProcessNode } from "@/types/siberai-api";

export interface ReportIncident {
  detail: ApiIncidentDetail;
  analysis: ApiIncidentAnalysis | null;
}

class Html {
  readonly text: string;

  constructor(text: string) {
    this.text = text;
  }
}

const ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

/** A log can hold text written by an attacker, so every value is escaped unless html`` made it. */
function html(parts: TemplateStringsArray, ...values: (string | number | Html | Html[])[]): Html {
  const written = values.map((value) => {
    if (value instanceof Html) return value.text;
    if (Array.isArray(value)) return value.map((item) => item.text).join("");
    return String(value).replace(/[&<>"']/g, (character) => ESCAPES[character]);
  });
  return new Html(String.raw({ raw: parts }, ...written));
}

const NOTHING = new Html("");
const MAX_INDENT = 8;
const STYLE = new Html(`
  body { margin: 0 auto; max-width: 60rem; padding: 2.5rem 1.5rem; color: #1b2430; background: #fff; font: 15px/1.55 system-ui, sans-serif; }
  h1 { margin: 0; font-size: 1.6rem; } h2 { margin: 0; font-size: 1.25rem; } h3 { margin: 1.75rem 0 .5rem; font-size: 1rem; }
  p { margin: .35rem 0; } ul { margin: 0; padding-left: 1.2rem; } a { color: #075985; }
  .muted, time { color: #55606e; } .text, code { overflow-wrap: anywhere; }
  code { display: block; margin: .25rem 0; font: 12.5px/1.5 ui-monospace, monospace; }
  dl { display: flex; flex-wrap: wrap; gap: .75rem 2rem; margin: 1rem 0 0; } dt { color: #55606e; font-size: .8rem; } dd { margin: 0; font-weight: 600; }
  article { margin-top: 2.5rem; border-top: 2px solid #1b2430; padding-top: 1.5rem; }
  .process { border-left: 2px solid #cbd2da; margin-bottom: .75rem; padding-left: .85rem; } .process.detected { border-color: #b42318; }
  table { width: 100%; border-collapse: collapse; } td { border-top: 1px solid #dfe4ea; padding: .4rem 0; vertical-align: top; } td:first-child { width: 5.5rem; }
  @media print { body { max-width: none; padding: 0; } .process, tr { break-inside: avoid; } }
`);

function fact(label: string, value: string): Html {
  return html`<div><dt>${label}</dt><dd class="text">${value}</dd></div>`;
}

function list(title: string, items: Html[]): Html {
  return items.length ? html`<h3>${title}</h3><ul>${items.map((item) => html`<li class="text">${item}</li>`)}</ul>` : NOTHING;
}

function processHtml(node: ApiProcessNode): Html {
  const rules = [...Map.groupBy(node.detections, (item) => item.rule_id).values()];
  const decoded = node.detections.map((item) => item.evidence.decoded_command).find((item) => typeof item === "string");
  return html`<div class="process${node.detections.length ? " detected" : ""}" style="margin-left:${Math.min(node.depth, MAX_INDENT) * 1.25}rem">
<strong class="text">${node.process ?? "Unknown process"}</strong> ${node.timestamp ? html`<time>${formatTime(node.timestamp)}</time>` : NOTHING}
${node.in_incident ? NOTHING : html`<span class="muted">started this chain, not part of the incident</span>`}
${node.command_line ? html`<code>${node.command_line}</code>` : NOTHING}
${decoded ? html`<p class="muted">Decoded command</p><code>${String(decoded)}</code>` : NOTHING}
${rules.map(([detection, ...repeats]) => html`<p>${readable(detection.severity)}: ${detection.title}${repeats.length ? `, ${repeats.length + 1} times` : ""}</p>`)}
</div>`;
}

function incidentHtml({ detail, analysis }: ReportIncident): Html {
  const rules = Map.groupBy(detail.detections, (item) => item.event_id);
  const first = detail.events[0];
  const summary = summarizeIncident(detail);
  return html`<article>
<h2 class="text">${detail.title}</h2>
<dl>${[
    fact("Status", STATUS_LABELS[detail.status]),
    fact("Severity", readable(detail.severity)),
    fact("Verdict", detail.verdict ? VERDICTS[detail.verdict].label : "Not analyzed"),
    fact("Risk", `${detail.risk_score}/100`),
    fact("Host", detail.host ?? "Unknown"),
    ...(first ? [fact("First event", formatDateTime(first.timestamp))] : []),
  ]}</dl>
${list("What happened", summary.steps.map((step) => html`${step}`))}
${summary.others.length ? html`<p class="muted text">Also ran: ${describeOthers(summary)}</p>` : NOTHING}
${list("Why it matters", summary.why.map((reason) => html`${reason}`))}
${analysis ? list("Why this verdict", analysis.reason_codes.map((code) => html`${readable(code)}`)) : NOTHING}
${analysis ? list("Recommended actions", analysis.recommended_actions.map((code) => html`${readable(code)}`)) : NOTHING}
${analysis ? list("MITRE ATT&CK techniques", analysis.mitre_techniques.map((id) => html`<a href="${techniqueUrl(id)}" rel="noreferrer">${id}</a> ${techniqueName(id) ?? ""}`)) : NOTHING}
<h3>Process tree</h3>
${detail.process_tree.map(processHtml)}
<h3>Timeline</h3>
<table>${detail.events.map((event) => html`<tr><td><time>${formatTime(event.timestamp)}</time></td><td class="text">${describeEvent(event)}${
    (rules.get(event.event_id) ?? []).map((item) => html`<div class="muted">${item.title}</div>`)}</td></tr>`)}</table>
</article>`;
}

/** One file that needs nothing else. The policy in it stops it from loading or running anything. */
export function buildReport({ title, notes = [], incidents, createdAt }: {
  title: string;
  notes?: string[];
  incidents: ReportIncident[];
  createdAt: Date;
}): string {
  return html`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>${STYLE}</style>
</head>
<body>
<h1 class="text">${title}</h1>
<p class="muted">Created by SiberAI on ${formatDateTime(createdAt.toISOString())}. Times are in UTC.</p>
${notes.map((note) => html`<p>${note}</p>`)}
<p class="muted">Fixed rules decided the verdicts. A person should review them before acting. This file can contain user names, file paths and commands from the log.</p>
${incidents.map(incidentHtml)}
</body>
</html>
`.text;
}
