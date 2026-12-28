"use client";

import { usePathname } from "next/navigation";

/** Labels the demo pages. The file page shows the visitor's own data, so the label would be wrong there. */
export function DemoNote() {
  if (usePathname() === "/app/analyze") return null;
  return (
    <p role="note" className="border-b border-amber-400/30 bg-amber-400/10 px-4 py-2.5 text-sm leading-6 text-amber-200 sm:px-6 lg:px-8">
      <strong className="font-semibold">Demo data.</strong> The attack is simulated. The detections, incidents and
      verdicts are the SiberAI engine&apos;s own output for it.
    </p>
  );
}
