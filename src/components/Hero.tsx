import Link from "next/link";
import { IncidentPreview } from "@/components/IncidentPreview";

const BUTTON =
  "inline-flex h-11 items-center justify-center rounded-md px-6 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-background";

export function Hero() {
  return (
    <section aria-labelledby="hero-heading" className="relative px-6 pb-20 pt-28 lg:pb-28 lg:pt-36">
      <div className="mx-auto grid max-w-6xl gap-14 lg:grid-cols-[1fr_1.05fr] lg:items-center lg:gap-12">
        <div>
          <h1
            id="hero-heading"
            className="text-4xl font-semibold leading-[1.1] tracking-tight text-foreground sm:text-5xl lg:text-6xl"
          >
            See the signal in the noise.
          </h1>

          <p className="mt-6 max-w-xl text-base leading-relaxed text-muted sm:text-lg">
            SiberAI reads the Sysmon log of a Windows computer, finds signs of an attack, and puts everything that
            belongs together in one incident with an explained verdict.
          </p>

          <div className="mt-10 flex flex-col gap-3 sm:flex-row sm:items-center">
            <Link href="/app/analyze" className={`${BUTTON} bg-accent text-background hover:bg-accent/90`}>
              Analyze a file
            </Link>
            <Link
              href="/app/incidents"
              className={`${BUTTON} border border-border bg-surface/50 text-foreground hover:border-accent/40 hover:bg-surface`}
            >
              Open the demo console
            </Link>
          </div>
          <p className="mt-4 text-sm leading-6 text-muted">
            Your file stays in your browser. If you don&apos;t have one, the page has a sample.
          </p>
        </div>

        <IncidentPreview />
      </div>
    </section>
  );
}
