import type { Metadata } from "next";
import { AppNavigation } from "@/components/app/AppNavigation";
import { isDemo } from "@/lib/siberai-api";

export const metadata: Metadata = {
  title: "Security Overview | SiberAI",
  description: "SiberAI security operations overview.",
  alternates: {
    canonical: "/app",
  },
  robots: {
    index: false,
    follow: false,
  },
};

export default function ProductLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen bg-[#080d15] text-foreground">
      <AppNavigation />
      <div className="lg:pl-64">
        {isDemo() && (
          <p role="note" className="border-b border-amber-400/30 bg-amber-400/10 px-4 py-2.5 text-sm leading-6 text-amber-200 sm:px-6 lg:px-8">
            <strong className="font-semibold">Demo data.</strong> The attack is simulated. The detections, incidents and
            verdicts are the SiberAI engine&apos;s own output for it.
          </p>
        )}
        {children}
      </div>
    </div>
  );
}
