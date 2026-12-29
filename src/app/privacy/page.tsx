import type { Metadata } from "next";
import { PolicyLink, PolicyPage, PolicySection } from "@/components/PolicyPage";
import { SITE } from "@/lib/constants";

export const metadata: Metadata = {
  title: "Privacy Policy | SiberAI",
  description: "What siberai.dev and SiberAI do with your data.",
  alternates: { canonical: `${SITE.url}/privacy` },
};

export default function PrivacyPage() {
  return (
    <PolicyPage title="Privacy Policy" updated="December 30, 2026">
      <p>
        SiberAI is a personal project by Servet Cakir. In short, {SITE.domain} has no accounts, no analytics, no ads and
        no cookies, and a file you analyze never leaves your browser.
      </p>

      <PolicySection title="Files you analyze">
        <p>
          The analysis runs inside your browser. Your file, and what SiberAI finds in it, are not sent to us or anyone
          else. The results disappear when you leave the page, unless you download a report. A report can contain user
          names, file paths and commands from your log, so check it before you share it.
        </p>
      </PolicySection>

      <PolicySection title="What the website stores">
        <p>
          When you close a demo incident or mark it as a false alarm, your browser remembers that until you close the
          tab. It is not sent to us.
        </p>
        <p>
          The website is hosted by Vercel. Like any web host, Vercel processes technical details such as your IP
          address, browser and the page you asked for, to deliver the site and stop abuse. Its{" "}
          <PolicyLink href="https://vercel.com/legal/privacy-policy">privacy policy</PolicyLink> explains more.
        </p>
      </PolicySection>

      <PolicySection title="SiberAI on your own computer">
        <p>
          When you run SiberAI yourself, events and incidents are saved in a database on that computer. SiberAI does not
          send them to us.
        </p>
        <p>
          The Claude explanation is optional and off by default. If you turn it on and approve a request, the text you
          were shown is sent from your computer to Anthropic, under your own Anthropic account and its{" "}
          <PolicyLink href="https://www.anthropic.com/legal/privacy">privacy policy</PolicyLink>. SiberAI hides the user
          names, computer names and passwords it recognizes, but it can miss some. This feature is not on{" "}
          {SITE.domain}.
        </p>
      </PolicySection>

      <PolicySection title="Links and GitHub">
        <p>
          The site links to GitHub, which has its own privacy policy. Issues there are public, so do not post logs or
          personal details in them.
        </p>
      </PolicySection>

      <PolicySection title="Changes and contact">
        <p>
          When this policy changes, the date above changes too. For questions, open an issue on{" "}
          <PolicyLink href={`${SITE.githubUrl}/issues`}>GitHub</PolicyLink>.
        </p>
      </PolicySection>
    </PolicyPage>
  );
}
