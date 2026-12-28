import type { Metadata } from "next";
import { ConsolePage } from "@/components/app/ConsoleParts";
import { FileAnalyzer } from "@/components/app/FileAnalyzer";

export const metadata: Metadata = {
  title: "Analyze a file | SiberAI",
  description: "Run the SiberAI engine on your own Sysmon events, in your browser.",
};

export default function AnalyzePage() {
  return (
    <ConsolePage title="Analyze a file" description="Run the SiberAI engine on Sysmon events from a Windows computer.">
      <FileAnalyzer />
    </ConsolePage>
  );
}
