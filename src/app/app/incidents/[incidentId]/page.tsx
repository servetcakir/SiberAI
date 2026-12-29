import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { EngineUnavailable } from "@/components/app/ConsoleParts";
import { ClaudeExplanation } from "@/components/app/ClaudeExplanation";
import { ConsoleIncidentActions } from "@/components/app/IncidentActions";
import { IncidentView } from "@/components/app/IncidentView";
import { claudeEnabled } from "@/lib/claude";
import { incidentFacts } from "@/lib/incident-facts";
import { getIncident, isDemo, SiberAiApiError } from "@/lib/siberai-api";

export const metadata: Metadata = { title: "Incident | SiberAI" };
export const dynamic = "force-dynamic";

function BackLink() {
  return (
    <Link href="/app/incidents" className="text-sm text-muted hover:text-accent focus-visible:rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">
      <span aria-hidden="true">←</span> All incidents
    </Link>
  );
}

export default async function IncidentPage({ params }: { params: Promise<{ incidentId: string }> }) {
  const { incidentId } = await params;
  let incident;
  try {
    incident = await getIncident(incidentId);
  } catch (error) {
    if (!(error instanceof SiberAiApiError)) throw error;
    return (
      <main className="mx-auto min-h-screen max-w-[1400px] px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
        <BackLink />
        <h1 className="sr-only">Incident</h1>
        <div className="mt-6"><EngineUnavailable /></div>
      </main>
    );
  }
  if (!incident) notFound();

  return (
    <main className="mx-auto min-h-screen max-w-[1400px] px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
      <BackLink />
      <IncidentView
        detail={incident.detail}
        analysis={incident.analysis}
        actions={<ConsoleIncidentActions detail={incident.detail} analysis={incident.analysis} demo={isDemo()} />}
        explanation={claudeEnabled() && <ClaudeExplanation incidentId={incident.detail.incident_id} text={incidentFacts(incident.detail).text} />}
      />
    </main>
  );
}
