"use client";

import { useEffect, useRef, useState } from "react";
import { BUTTON, Message, Panel, SeverityBadge } from "@/components/app/ConsoleParts";
import { IncidentActions, ReportButton } from "@/components/app/IncidentActions";
import { IncidentExplorer } from "@/components/app/IncidentExplorer";
import { IncidentView } from "@/components/app/IncidentView";
import { formatDateTime } from "@/lib/console-format";
import { NO_FILTERS } from "@/lib/incident-filter";
import type { ApiIncidentStatus, FileAnalysis } from "@/types/siberai-api";

// Windows keeps up to 64 MB of Sysmon events unless someone changes it.
const MAX_EVTX_MB = 80;
const MAX_XML_MB = 20;
const SAMPLE = "/sample-sysmon.xml";
const EXPORT_COMMAND = "wevtutil epl Microsoft-Windows-Sysmon/Operational sysmon.evtx";

const ERRORS: Record<string, { title: string; text: string }> = {
  too_large: { title: "The file is too large", text: `An .evtx file can be up to ${MAX_EVTX_MB} MB, and an XML file up to ${MAX_XML_MB} MB.` },
  too_many_events: { title: "The file has more than 10,000 events", text: "Export fewer events, then try again." },
  no_events: { title: "No Sysmon events in this file", text: "Choose a file saved from the Sysmon log. The steps below show how." },
  engine_not_loaded: { title: "The engine did not load", text: "Check your connection and try again. An up-to-date browser is needed." },
  sample_not_loaded: { title: "The sample file did not load", text: "Check your connection and try again." },
  failed: { title: "The engine could not finish", text: "Something went wrong while reading this file. A file with fewer events may work." },
};

type State =
  | { step: "choose"; error?: string }
  | { step: "working"; name: string; progress?: { done: number; total: number } }
  | { step: "done"; name: string; result: FileAnalysis };

type WorkerMessage = { progress?: { done: number; total: number }; result?: FileAnalysis; error?: string };

export function FileAnalyzer() {
  const [state, setState] = useState<State>({ step: "choose" });
  const worker = useRef<Worker | null>(null);

  function stopWorker() {
    worker.current?.terminate();
    worker.current = null;
  }

  useEffect(() => stopWorker, []);

  function analyze(file: File) {
    if (file.size > MAX_EVTX_MB * 1024 * 1024) {
      setState({ step: "choose", error: "too_large" });
      return;
    }
    setState({ step: "working", name: file.name });
    worker.current ??= new Worker("/analyzer/worker.mjs", { type: "module" });
    worker.current.onmessage = ({ data }: MessageEvent<WorkerMessage>) => {
      if (data.progress) setState({ step: "working", name: file.name, progress: data.progress });
      else if (data.result) setState({ step: "done", name: file.name, result: data.result });
      else setState({ step: "choose", error: data.error });
    };
    worker.current.onerror = () => {
      stopWorker();
      setState({ step: "choose", error: "engine_not_loaded" });
    };
    worker.current.postMessage(file);
  }

  async function analyzeSample() {
    try {
      const response = await fetch(SAMPLE);
      if (!response.ok) throw new Error(`The sample returned ${response.status}`);
      analyze(new File([await response.blob()], "sample-sysmon.xml"));
    } catch {
      setState({ step: "choose", error: "sample_not_loaded" });
    }
  }

  if (state.step === "working") {
    return <Working name={state.name} progress={state.progress} onCancel={() => { stopWorker(); setState({ step: "choose" }); }} />;
  }
  if (state.step === "done") {
    return <Results name={state.name} result={state.result} onReset={() => setState({ step: "choose" })} />;
  }
  return <ChooseFile error={state.error} onFile={analyze} onSample={analyzeSample} />;
}

function ChooseFile({ error, onFile, onSample }: { error?: string; onFile: (file: File) => void; onSample: () => void }) {
  const [dragging, setDragging] = useState(false);
  const problem = error ? ERRORS[error] ?? ERRORS.failed : null;

  return (
    <div className="max-w-4xl space-y-5">
      {problem && (
        <div role="alert" className="rounded-lg border border-red-400/30 bg-red-400/10 px-4 py-3 text-sm leading-6">
          <p className="font-medium text-red-200">{problem.title}</p>
          <p className="text-red-200/80">{problem.text}</p>
        </div>
      )}
      <div
        onDragOver={(event) => { event.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        onDrop={(event) => {
          event.preventDefault();
          setDragging(false);
          const file = event.dataTransfer.files[0];
          if (file) onFile(file);
        }}
        className={`rounded-lg border border-dashed px-6 py-12 text-center transition-colors ${dragging ? "border-accent bg-accent/[0.08]" : "border-muted/40 bg-surface/20"}`}
      >
        <p className="text-base font-semibold text-foreground">Drop a Sysmon log here</p>
        <div className="mt-5 flex flex-wrap justify-center gap-3">
          <label className="cursor-pointer rounded-md bg-accent px-4 py-2 text-sm font-medium text-background transition-opacity hover:opacity-90 focus-within:ring-2 focus-within:ring-accent focus-within:ring-offset-2 focus-within:ring-offset-background">
            Choose a file
            <input
              type="file"
              accept=".evtx,.xml,text/xml,application/xml"
              className="sr-only"
              onChange={(event) => { const file = event.target.files?.[0]; if (file) onFile(file); }}
            />
          </label>
          <button type="button" onClick={onSample} className={BUTTON}>Try a sample file</button>
        </div>
        <p className="mx-auto mt-6 max-w-md text-sm leading-6 text-muted">
          Your file stays in this browser. Nothing is uploaded, and the results disappear when you leave this page.
        </p>
      </div>

      <Panel title="How to get a file" note="On a Windows computer that has Sysmon installed.">
        <ol className="list-decimal space-y-3 py-4 pl-9 pr-4 text-sm leading-6 text-foreground marker:text-muted">
          <li>Open Command Prompt as administrator.</li>
          <li>
            Run this command. It saves the Sysmon log to a file:
            <code className="mt-2 block select-all rounded-md border border-border bg-background px-3 py-2 font-mono text-xs leading-5 [overflow-wrap:anywhere]">{EXPORT_COMMAND}</code>
          </li>
          <li>Choose the new sysmon.evtx file here.</li>
        </ol>
        <p className="border-t border-border px-4 py-3 text-xs leading-5 text-muted">
          Up to {MAX_EVTX_MB} MB. From a longer log, the newest 10,000 events are used. The first analysis downloads the engine, about 6 MB.
        </p>
      </Panel>
    </div>
  );
}

function Working({ name, progress, onCancel }: { name: string; progress?: { done: number; total: number }; onCancel: () => void }) {
  return (
    <section className="max-w-4xl rounded-lg border border-border bg-surface/20 px-6 py-12 text-center">
      <h2 role="status" className="text-base font-semibold text-foreground">{progress ? "Analyzing" : "Reading the file"}</h2>
      <p className="mt-2 text-sm text-muted [overflow-wrap:anywhere]">{name}</p>
      <progress
        aria-label="Analysis progress"
        value={progress?.done}
        max={progress?.total}
        className="mx-auto mt-6 block h-2 w-full max-w-sm accent-accent"
      />
      <p className="mt-2 h-5 text-sm tabular-nums text-muted">
        {progress && `${progress.done.toLocaleString("en-US")} of ${progress.total.toLocaleString("en-US")} events`}
      </p>
      <button type="button" onClick={onCancel} className={`mt-5 ${BUTTON}`}>Cancel</button>
    </section>
  );
}

function plural(count: number, one: string, many = `${one}s`) {
  return `${count.toLocaleString("en-US")} ${count === 1 ? one : many}`;
}

function Results({ name, result, onReset }: { name: string; result: FileAnalysis; onReset: () => void }) {
  const [openId, setOpenId] = useState<string | null>(null);
  const top = useRef<HTMLDivElement>(null);
  const [filters, setFilters] = useState(NO_FILTERS);
  const [marks, setMarks] = useState<Record<string, ApiIncidentStatus>>({});
  const { summary } = result;
  const incidents = result.incidents.map(({ detail, analysis }) => ({
    detail: { ...detail, status: marks[detail.incident_id] ?? detail.status }, analysis,
  }));
  const opened = incidents.find((item) => item.detail.incident_id === openId);

  // Start each view from its top, also for people who use a keyboard or screen reader.
  useEffect(() => {
    top.current?.focus({ preventScroll: true });
    window.scrollTo({ top: 0, behavior: "instant" });
  }, [openId]);

  if (opened) {
    return (
      <div ref={top} tabIndex={-1} className="outline-none">
        <button type="button" onClick={() => setOpenId(null)} className="text-sm text-muted hover:text-accent focus-visible:rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">
          <span aria-hidden="true">←</span> All results
        </button>
        <IncidentView
          detail={opened.detail}
          analysis={opened.analysis}
          linkEvents={false}
          actions={
            <IncidentActions
              incident={opened}
              onStatus={(status) => setMarks({ ...marks, [opened.detail.incident_id]: status })}
              note="Your changes disappear when you leave this page. A report keeps them."
            />
          }
        />
      </div>
    );
  }

  const skipped = [
    result.older_not_read && "Only the newest events were read.",
    result.damaged > 0 && `${plural(result.damaged, "damaged event")} skipped.`,
    result.unsupported > 0 && `${plural(result.unsupported, "event")} skipped because no rule uses them.`,
  ].filter(Boolean).join(" ");
  const limited = summary.open_incidents > incidents.length ? `Showing the ${incidents.length} with the highest risk.` : undefined;
  const until = summary.last_event_at !== result.first_event_at && summary.last_event_at && formatDateTime(summary.last_event_at);
  const totals = [
    { label: "Incidents", value: summary.open_incidents },
    { label: "Detections", value: summary.detections },
    { label: "Events", value: summary.events },
    { label: "Hosts", value: summary.hosts },
  ];

  return (
    <div ref={top} tabIndex={-1} className="space-y-5 outline-none">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0 text-sm leading-6">
          <h2 className="font-semibold text-foreground [overflow-wrap:anywhere]">{name}</h2>
          <p className="text-muted">
            {formatDateTime(result.first_event_at)}{until && ` to ${until}`}. {skipped}
          </p>
        </div>
        <div className="flex flex-wrap gap-3">
          {incidents.length > 0 && (
            <ReportButton
              title={`Analysis of ${name}`}
              notes={[
                `${plural(summary.events, "event")}, ${plural(summary.detections, "detection")} and ${plural(summary.open_incidents, "incident")}.`,
                ...(limited ? [limited] : []),
                ...(skipped ? [skipped] : []),
              ]}
              incidents={incidents}
            />
          )}
          <button type="button" onClick={onReset} className={BUTTON}>Analyze another file</button>
        </div>
      </div>

      <dl className="grid grid-cols-2 divide-border rounded-lg border border-border bg-surface/20 sm:grid-cols-4 sm:divide-x">
        {totals.map((item) => (
          <div key={item.label} className="px-4 py-4">
            <dt className="text-xs text-muted">{item.label}</dt>
            <dd className="mt-1 text-2xl font-semibold tabular-nums text-foreground">{item.value.toLocaleString("en-US")}</dd>
          </div>
        ))}
      </dl>

      {incidents.length > 0 ? (
        <IncidentExplorer incidents={incidents.map((item) => item.detail)} filters={filters} onFilters={setFilters} onOpen={setOpenId} note={limited} />
      ) : (
        <Message title={summary.detections > 0 ? "No incidents" : "No rule matched"}>
          {summary.detections > 0
            ? "Some rules matched, but none with high or critical severity."
            : "None of the engine's rules matched these events. This does not prove that the computer is safe."}
        </Message>
      )}

      {summary.top_rules.length > 0 && (
        <Panel title="Most triggered rules">
          <ul className="divide-y divide-border">
            {summary.top_rules.map((rule) => (
              <li key={rule.rule_id} className="flex items-start gap-3 px-4 py-3 text-sm">
                <SeverityBadge severity={rule.severity} />
                <span className="min-w-0 flex-1 text-foreground">{rule.title}</span>
                <span className="tabular-nums text-muted">{rule.count}</span>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  );
}
