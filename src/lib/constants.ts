export const SITE = {
  name: "SiberAI",
  domain: "siberai.dev",
  url: "https://siberai.dev",
  version: "0.8",
  // engine/tests/test_detection_rules.py checks this number.
  ruleCount: 48,
  githubUrl: "https://github.com/servetcakir/SiberAI",
} as const;

export const NAV_LINKS = [
  { label: "How it works", href: "#how-it-works" },
  { label: "Results", href: "#results" },
  { label: "Beta status", href: "#beta" },
  { label: "GitHub", href: SITE.githubUrl, external: true },
] as const;
