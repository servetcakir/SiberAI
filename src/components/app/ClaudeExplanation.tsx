"use client";

import { useState, useTransition } from "react";
import { explainIncident } from "@/app/app/incidents/actions";
import { BUTTON } from "@/components/app/ConsoleParts";
import type { ExplanationProblem, ExplanationResult } from "@/lib/claude";

const PROBLEMS: Record<ExplanationProblem, string> = {
  off: "Claude is turned off, or this page was not opened on your own computer.",
  changed: "The incident changed after you read the text, so nothing was sent. Refresh the page and try again.",
  engine: "The incident could not be read, so nothing was sent. Check that the engine API is running.",
  sign_in: "Claude did not accept the sign-in on this computer. Run \"ant auth login\", then try again.",
  credit: "Your Claude API account has no credit left.",
  busy: "Claude is busy or your account reached a limit. Try again in a minute.",
  offline: "Claude could not be reached. Check your internet connection.",
  refused: "Claude declined to explain this incident. The summary above does not need it.",
  failed: "Claude did not give a complete answer. You can try again.",
};

/** Asks Claude for an explanation, after showing the exact text that would leave the computer. */
export function ClaudeExplanation({ incidentId, text }: { incidentId: string; text: string }) {
  // Keep the text the person is reading, even if the page refreshes behind it.
  const [preview, setPreview] = useState<string | null>(null);
  const [result, setResult] = useState<ExplanationResult | null>(null);
  const [busy, startAsking] = useTransition();

  function send(approved: string) {
    startAsking(async () => {
      // The request itself fails when the dashboard was stopped.
      const answer = await explainIncident(incidentId, approved).catch((): ExplanationResult => ({ problem: "engine" }));
      startAsking(() => {
        setResult(answer);
        if ("explanation" in answer || answer.problem === "changed") setPreview(null);
      });
    });
  }

  const explanation = result && "explanation" in result ? result.explanation : null;
  return (
    <div className="border-t border-border px-4 py-4 text-sm leading-6">
      {explanation ? (
        <section aria-labelledby="claude-heading">
          <h3 id="claude-heading" className="font-medium text-foreground">Claude&apos;s explanation</h3>
          <p className="text-xs text-muted">Written by AI, so it can be wrong. It did not decide the verdict, and it is not saved.</p>
          <p className="mt-3 text-foreground [overflow-wrap:anywhere]">{explanation.whatHappened}</p>
          <p className="mt-3 text-foreground [overflow-wrap:anywhere]">{explanation.whyItMatters}</p>
          <h4 className="mt-4 font-medium text-foreground">Check first</h4>
          <ul className="mt-1 list-disc space-y-1.5 pl-5 text-foreground marker:text-muted">
            {explanation.checkFirst.map((item) => <li key={item} className="[overflow-wrap:anywhere]">{item}</li>)}
          </ul>
          {explanation.notInLog.length > 0 && (
            <p className="mt-3 text-amber-300 [overflow-wrap:anywhere]">Not in the text that was sent: {explanation.notInLog.join(", ")}. Check this before you rely on it.</p>
          )}
        </section>
      ) : preview === null ? (
        <button type="button" onClick={() => { setPreview(text); setResult(null); }} className={BUTTON}>Explain with Claude</button>
      ) : (
        <section aria-labelledby="claude-heading">
          <h3 id="claude-heading" className="font-medium text-foreground">Send this to Claude?</h3>
          <p className="mt-1 text-muted">
            This text goes to Anthropic, the company behind Claude, and your API account pays for it. Names and passwords are
            hidden where SiberAI recognizes them. Read it first, because it can miss some.
          </p>
          <pre tabIndex={0} aria-label="Text to send" className="mt-3 max-h-72 overflow-auto whitespace-pre-wrap rounded-md border border-border bg-background p-3 font-mono text-xs leading-5 text-muted [overflow-wrap:anywhere] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">{preview}</pre>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <button type="button" disabled={busy} onClick={() => send(preview)} className={BUTTON}>Send to Claude</button>
            <button type="button" disabled={busy} onClick={() => { setPreview(null); setResult(null); }} className={BUTTON}>Cancel</button>
            <p role="status" className="text-muted">{busy && "Waiting for Claude…"}</p>
          </div>
        </section>
      )}
      {result && "problem" in result && !busy && <p role="alert" className="mt-3 text-red-300">{PROBLEMS[result.problem]}</p>}
    </div>
  );
}
