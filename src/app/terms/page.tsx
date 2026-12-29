import type { Metadata } from "next";
import { PolicyLink, PolicyPage, PolicySection } from "@/components/PolicyPage";
import { SITE } from "@/lib/constants";

export const metadata: Metadata = {
  title: "Terms of Use | SiberAI",
  description: "The terms for using siberai.dev and SiberAI.",
  alternates: { canonical: `${SITE.url}/terms` },
};

export default function TermsPage() {
  return (
    <PolicyPage title="Terms of Use" updated="December 30, 2026">
      <p>
        SiberAI is a personal project by Servet Cakir. By using {SITE.domain} or running SiberAI, you agree to these
        terms. The <PolicyLink href="/privacy">Privacy Policy</PolicyLink> explains what happens to your data.
      </p>

      <PolicySection title="What SiberAI can and cannot do">
        <p>
          SiberAI is a beta that helps you look through Windows events. It misses some attacks, and it can raise false
          alarms. A result without incidents does not mean that a computer is safe.
        </p>
        <p>
          It does not block or remove anything, and it does not replace antivirus software, backups or a security
          professional. Check its verdicts and suggestions, and any explanation written by AI, before you act on them.
        </p>
      </PolicySection>

      <PolicySection title="Use it with permission">
        <p>
          Watch only computers, and analyze only logs, that are yours or that you have permission to examine. Logs can
          contain other people&apos;s data. Do not use SiberAI to break the law, or try to disrupt this website.
        </p>
      </PolicySection>

      <PolicySection title="The demo">
        <p>
          The incidents in the demo console are simulated. The computers and people in them are not real.
        </p>
      </PolicySection>

      <PolicySection title="No warranty">
        <p>
          SiberAI is free and provided as it is, without a promise that it will be available, correct or fit for a
          certain purpose. As far as the law allows, its developer is not responsible for losses that come from using
          it. Nothing here limits rights that the law gives you.
        </p>
      </PolicySection>

      <PolicySection title="Names">
        <p>
          Windows and Sysmon belong to Microsoft, and Claude belongs to Anthropic. SiberAI is not connected to either
          company.
        </p>
      </PolicySection>

      <PolicySection title="Changes and contact">
        <p>
          When these terms change, the date above changes too. For questions, open an issue on{" "}
          <PolicyLink href={`${SITE.githubUrl}/issues`}>GitHub</PolicyLink>.
        </p>
      </PolicySection>
    </PolicyPage>
  );
}
