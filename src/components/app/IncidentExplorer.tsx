"use client";

import { useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { BUTTON, CONTROL_STYLES, IncidentList, Panel } from "@/components/app/ConsoleParts";
import { STATUS_LABELS } from "@/lib/console-format";
import { useDemoMarks } from "@/lib/demo-marks";
import {
  filterIncidents, filtersFromUrl, filtersToUrl, hostsOf, NO_FILTERS, SEVERITIES, STATUSES, type IncidentFilters,
} from "@/lib/incident-filter";
import type { ApiIncident } from "@/types/siberai-api";

function useMarked(incidents: ApiIncident[], demo: boolean) {
  const marks = useDemoMarks(demo);
  return incidents.map((item) => ({ ...item, status: marks[item.incident_id] ?? item.status }));
}

export function IncidentExplorer({ incidents, filters, onFilters, onOpen, note }: {
  incidents: ApiIncident[];
  filters: IncidentFilters;
  onFilters: (filters: IncidentFilters) => void;
  onOpen?: (incidentId: string) => void;
  note?: string;
}) {
  const shown = filterIncidents(incidents, filters);
  const hosts = hostsOf(incidents);
  const filtered = filtersToUrl(filters) !== filtersToUrl(NO_FILTERS);

  return (
    <Panel title={incidents.length === 1 ? "1 incident" : `${incidents.length} incidents`} note={note}>
      <div className="border-b border-border p-4">
        <div className="grid grid-cols-2 gap-3 xl:grid-cols-[minmax(240px,1fr)_160px_170px_160px_auto]">
          <input
            type="search" aria-label="Search incidents" placeholder="Search by title, rule or computer"
            value={filters.query} onChange={(event) => onFilters({ ...filters, query: event.target.value })}
            className={`${CONTROL_STYLES} col-span-2 w-full xl:col-span-1`}
          />
          <select aria-label="Status" value={filters.status} onChange={(event) => onFilters({ ...filters, status: event.target.value as IncidentFilters["status"] })} className={`${CONTROL_STYLES} min-w-0`}>
            <option value="all">All statuses</option>
            {STATUSES.map((value) => <option key={value} value={value}>{STATUS_LABELS[value]}</option>)}
          </select>
          <select aria-label="Severity" value={filters.severity} onChange={(event) => onFilters({ ...filters, severity: event.target.value as IncidentFilters["severity"] })} className={`${CONTROL_STYLES} min-w-0`}>
            <option value="all">All severities</option>
            {SEVERITIES.map((value) => <option key={value} value={value}>{value[0].toUpperCase() + value.slice(1)}</option>)}
          </select>
          <select aria-label="Computer" value={filters.host} onChange={(event) => onFilters({ ...filters, host: event.target.value })} className={`${CONTROL_STYLES} min-w-0`}>
            <option value="all">All computers</option>
            {/* A saved link can name a computer that is no longer in the list. */}
            {[...new Set([...hosts, ...(filters.host === "all" ? [] : [filters.host])])].map((value) => <option key={value} value={value}>{value}</option>)}
          </select>
          <button type="button" onClick={() => onFilters(NO_FILTERS)} disabled={!filtered} className={BUTTON}>Show all</button>
        </div>
        <p className="mt-3 text-xs text-muted" aria-live="polite">Showing {shown.length} of {incidents.length}</p>
      </div>
      {shown.length > 0 ? (
        <IncidentList incidents={shown} onOpen={onOpen} />
      ) : (
        <p className="px-4 py-12 text-center text-sm text-muted">
          {filters.status === "open" && filtersToUrl(filters) === "" ? "No open incidents. Choose Show all to see the ones you reviewed." : "No incident matches these filters."}
        </p>
      )}
    </Panel>
  );
}

/** The incidents page. Filters are kept in the address, so going back to the list restores them. */
export function ConsoleIncidents({ incidents, demo, note }: { incidents: ApiIncident[]; demo: boolean; note?: string }) {
  const params = useSearchParams();
  const [filters, setFilters] = useState(() => filtersFromUrl(params));
  const address = filtersToUrl(filters);

  useEffect(() => {
    // Browsers limit how often the address may change, so wait until typing stops.
    const timer = setTimeout(() => {
      if (address !== window.location.search) window.history.replaceState(null, "", `${window.location.pathname}${address}`);
    }, 300);
    return () => clearTimeout(timer);
  }, [address]);

  return <IncidentExplorer incidents={useMarked(incidents, demo)} filters={filters} onFilters={setFilters} note={note} />;
}

export function OpenIncidentCount({ count, incidents, demo }: { count: number; incidents: ApiIncident[]; demo: boolean }) {
  const marked = useMarked(incidents, demo);
  return demo ? marked.filter((item) => item.status === "open").length : count;
}

export function OpenIncidents({ incidents, demo }: { incidents: ApiIncident[]; demo: boolean }) {
  const open = useMarked(incidents, demo).filter((item) => item.status === "open");
  return open.length > 0 ? <IncidentList incidents={open} /> : <p className="px-4 py-8 text-sm text-muted">No open incidents.</p>;
}
