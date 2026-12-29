import { SITE } from "@/lib/constants";

const RESULTS = [
  {
    value: "15 of 41",
    title: "attack recordings noticed",
    detail: "Before 17 of the rules were written, it noticed 6. The recordings were kept aside while writing them.",
  },
  {
    value: "29 of 181",
    title: "files noticed in a second, harder collection",
    detail: "Many of these files hold only a few events. This was measured with the first 42 rules.",
  },
  {
    value: "0",
    title: "false incidents on a clean Windows 11 computer",
    detail: "The engine read 659,357 events, recorded while common programs were installed and used.",
  },
] as const;

export function Results() {
  return (
    <section id="results" aria-labelledby="results-heading" className="border-t border-border/60 px-6 py-24">
      <div className="mx-auto max-w-6xl">
        <div className="mb-10 max-w-2xl">
          <h2 id="results-heading" className="text-2xl font-semibold tracking-tight text-foreground sm:text-3xl">
            Measured on logs it had not seen
          </h2>
          <p className="mt-3 leading-relaxed text-muted">
            Each result comes from public logs that were not used to write the rules being tested. It still misses many
            attacks, so use it next to other security tools.
          </p>
        </div>

        <ul className="divide-y divide-border border-y border-border">
          {RESULTS.map((result) => (
            <li key={result.title} className="grid gap-x-8 gap-y-2 py-6 md:grid-cols-[13rem_1fr] md:items-baseline">
              <p className="text-3xl font-semibold tabular-nums tracking-tight text-foreground">{result.value}</p>
              <div>
                <h3 className="font-medium text-foreground">{result.title}</h3>
                <p className="mt-1 text-sm leading-6 text-muted">{result.detail}</p>
              </div>
            </li>
          ))}
        </ul>

        <p className="mt-6 text-sm text-muted">
          <a
            href={`${SITE.githubUrl}#tested-against-recorded-attacks`}
            target="_blank"
            rel="noopener noreferrer"
            className="text-accent underline underline-offset-4 hover:text-foreground focus-visible:rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          >
            How this was measured
          </a>
        </p>
      </div>
    </section>
  );
}
