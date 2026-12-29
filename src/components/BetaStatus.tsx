import { SITE } from "@/lib/constants";

const WORKS_TODAY = [
  "Reading Sysmon events, live on Windows or from a saved log",
  "Starting everything with one command, and catching up on what happened while it was closed",
  "Detection, grouping and explained verdicts",
  "A plain summary of what happened in each incident",
  "Analyzing your own file in the browser",
  "A local database and API, with a console to look through them",
  "Searching incidents, closing them and marking false alarms",
  "Saving a report as one file",
] as const;

const NOT_YET = [
  "A simple installer for Windows",
  "Sign-in, so for now the console works only on your own computer",
] as const;

function List({ title, items }: { title: string; items: readonly string[] }) {
  return (
    <div>
      <h3 className="font-medium text-foreground">{title}</h3>
      <ul className="mt-4 space-y-3 text-sm leading-6 text-muted">
        {items.map((item) => (
          <li key={item} className="border-l border-border pl-4">{item}</li>
        ))}
      </ul>
    </div>
  );
}

export function BetaStatus() {
  return (
    <section id="beta" aria-labelledby="beta-heading" className="border-t border-border/60 px-6 py-24">
      <div className="mx-auto grid max-w-6xl gap-12 lg:grid-cols-[1fr_1.4fr]">
        <div>
          <h2 id="beta-heading" className="text-2xl font-semibold tracking-tight text-foreground sm:text-3xl">
            Version {SITE.version} is a beta
          </h2>
          <p className="mt-4 leading-relaxed text-muted">
            You can use it today. The demo console on this website shows a simulated attack, because there is no
            computer behind it to watch.
          </p>
          <p className="mt-4 leading-relaxed text-muted">
            Verdicts come from written rules, not from a trained AI model. On your own computer you can also ask Claude
            to explain an incident, if you turn that on. It cannot change the verdict.
          </p>
        </div>
        <div className="grid gap-10 sm:grid-cols-2">
          <List title="Works today" items={WORKS_TODAY} />
          <List title="Not there yet" items={NOT_YET} />
        </div>
      </div>
    </section>
  );
}
