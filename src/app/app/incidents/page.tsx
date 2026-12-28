import type { Metadata } from "next";
import { ConsolePage, EngineUnavailable, IncidentList, Message, Panel } from "@/components/app/ConsoleParts";
import { getIncidents, SiberAiApiError } from "@/lib/siberai-api";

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
        <Panel title={incidents.length === 1 ? "1 incident" : `${incidents.length} incidents`}>
          <IncidentList incidents={incidents} />
        </Panel>
      )}
    </ConsolePage>
  );
}
