import Link from "next/link";
import { SeverityBadge } from "@/components/app/ConsoleParts";
import { formatTime } from "@/lib/console-format";
import type { ApiProcessNode } from "@/types/siberai-api";

const MAX_INDENT = 8;

export function ProcessTree({ nodes }: { nodes: ApiProcessNode[] }) {
  return (
    <ol className="px-4 py-4">
      {nodes.map((node) => {
        const indent = Math.min(node.depth, MAX_INDENT);
        const detected = node.detections.length > 0;
        const decoded = node.detections.map((item) => item.evidence.decoded_command).find((item) => typeof item === "string");
        return (
          <li
            key={node.process_guid}
            className="flex [--step:0.75rem] sm:[--step:1.75rem]"
          >
            {Array.from({ length: indent }, (_, level) => (
              <span key={level} aria-hidden="true" className="w-[var(--step)] shrink-0 border-l border-border" />
            ))}
            <div className={`min-w-0 flex-1 border-l-2 py-3 pl-3 sm:pl-4 ${detected ? "border-red-400/70" : "border-border"}`}>
              <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                <span className="sr-only">Level {node.depth + 1}. </span>
                {node.event_id ? (
                  <Link
                    href={`/app/security-events/${encodeURIComponent(node.event_id)}`}
                    className="font-medium text-foreground underline-offset-4 hover:text-accent hover:underline focus-visible:rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                  >
                    {node.process ?? "Unknown process"}
                  </Link>
                ) : (
                  <span className="text-muted">{node.process ?? "Unknown process"}</span>
                )}
                {node.timestamp && (
                  <time dateTime={node.timestamp} className="text-xs tabular-nums text-muted">{formatTime(node.timestamp)}</time>
                )}
                {!node.in_incident && <span className="text-xs text-muted">started this chain, not part of the incident</span>}
              </div>
              {node.command_line && (
                <code className="mt-1.5 block font-mono text-xs leading-5 text-muted [overflow-wrap:anywhere]">{node.command_line}</code>
              )}
              {decoded && (
                <div className="mt-2 rounded-md border border-border bg-background px-3 py-2">
                  <p className="text-xs text-muted">Decoded command</p>
                  <code className="mt-1 block font-mono text-xs leading-5 text-foreground [overflow-wrap:anywhere]">{String(decoded)}</code>
                </div>
              )}
              {detected && (
                <ul className="mt-2.5 space-y-1.5">
                  {node.detections.map((detection) => (
                    <li key={detection.detection_id} className="flex items-start gap-2 text-sm text-foreground">
                      <SeverityBadge severity={detection.severity} />
                      <span>{detection.title}</span>
                    </li>
                  ))}
                </ul>
              )}
              {node.connections.map((connection) => (
                <p key={connection.event_id} className="mt-2 text-xs text-accent">
                  Connected to{" "}
                  <span className="font-mono">
                    {connection.destination_hostname ?? connection.destination_ip ?? "an unknown address"}
                    {connection.destination_port !== null && `:${connection.destination_port}`}
                  </span>{" "}
                  <time dateTime={connection.timestamp} className="tabular-nums text-muted">{formatTime(connection.timestamp)}</time>
                </p>
              ))}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
