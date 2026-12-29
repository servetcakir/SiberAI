import type { Metadata } from "next";
import { ConsolePage, EngineUnavailable, Message } from "@/components/app/ConsoleParts";
import { ConsoleIncidents } from "@/components/app/IncidentExplorer";
import { getIncidents, isDemo, MAX_INCIDENTS, SiberAiApiError } from "@/lib/siberai-api";

export const metadata: Metadata = { title: "Incidents | SiberAI", description: "Related activity grouped into incidents." };
export const dynamic = "force-dynamic";

export default async function IncidentsPage() {
  let incidents = null;
  try {
    incidents = await getIncidents();
  } catch (error) {
    if (!(error instanceof SiberAiApiError)) throw error;
  }
  return (
    <ConsolePage title="Incidents" description="Related activity from one chain of processes, grouped together.">
      {!incidents ? (
        <EngineUnavailable />
      ) : incidents.length === 0 ? (
        <Message title="No incidents yet">An incident opens when a rule finds something with high or critical severity.</Message>
      ) : (
        <ConsoleIncidents
          incidents={incidents}
          demo={isDemo()}
          note={incidents.length === MAX_INCIDENTS ? `Only ${MAX_INCIDENTS} incidents are loaded, open ones first.` : undefined}
        />
      )}
    </ConsolePage>
  );
}
