"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { LogoMark } from "@/components/LogoMark";
import { SITE } from "@/lib/constants";

const NAV_ITEMS = [
  { label: "Overview", href: "/app", icon: "overview" },
  { label: "Incidents", href: "/app/incidents", icon: "incidents" },
  { label: "Security Events", href: "/app/security-events", icon: "events" },
  { label: "Analyze a file", href: "/app/analyze", icon: "file" },
] as const;

function NavigationIcon({ name }: { name: (typeof NAV_ITEMS)[number]["icon"] }) {
  const common = {
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.5,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
  };

  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" className="h-4 w-4 shrink-0">
      {name === "overview" && (
        <>
          <rect x="3" y="3" width="7" height="7" rx="1" {...common} />
          <rect x="14" y="3" width="7" height="7" rx="1" {...common} />
          <rect x="3" y="14" width="7" height="7" rx="1" {...common} />
          <rect x="14" y="14" width="7" height="7" rx="1" {...common} />
        </>
      )}
      {name === "incidents" && (
        <>
          <circle cx="6" cy="5" r="2" {...common} />
          <circle cx="18" cy="12" r="2" {...common} />
          <circle cx="18" cy="19" r="2" {...common} />
          <path d="M6 7v12h10M6 12h10" {...common} />
        </>
      )}
      {name === "events" && (
        <>
          <path d="M12 3 3.5 19h17L12 3Z" {...common} />
          <path d="M12 9v4M12 16.5h.01" {...common} />
        </>
      )}
      {name === "file" && (
        <>
          <path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8l-5-5Z" {...common} />
          <path d="M14 3v5h5M12 17v-6M9.5 13.5 12 11l2.5 2.5" {...common} />
        </>
      )}
    </svg>
  );
}

function NavigationItems() {
  const pathname = usePathname();

  return NAV_ITEMS.map((item) => {
    const isActive = item.href === "/app" ? pathname === "/app" : pathname.startsWith(item.href);
    return (
      <Link
        key={item.label}
        href={item.href}
        aria-current={isActive ? "page" : undefined}
        className={`flex h-10 shrink-0 items-center gap-3 rounded-md px-3 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
          isActive
            ? "border border-accent/15 bg-accent/[0.08] font-medium text-accent"
            : "border border-transparent text-muted transition-colors hover:bg-surface/50 hover:text-foreground"
        }`}
      >
        <NavigationIcon name={item.icon} />
        <span>{item.label}</span>
      </Link>
    );
  });
}

export function AppNavigation() {
  return (
    <>
      <aside className="fixed inset-y-0 left-0 z-40 hidden w-64 border-r border-border bg-[#080d15] lg:flex lg:flex-col">
        <div className="flex h-16 items-center border-b border-border px-5">
          <Link
            href="/"
            className="flex items-center gap-2.5 text-sm font-semibold text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          >
            <LogoMark className="h-5 w-5 text-accent" />
            {SITE.name}
            <span className="font-mono text-[9px] uppercase tracking-widest text-muted">Console</span>
          </Link>
        </div>

        <nav aria-label="Application navigation" className="flex-1 px-3 py-5">
          <div className="space-y-1">
            <NavigationItems />
          </div>
        </nav>

        <p className="border-t border-border px-5 py-4 text-xs text-muted">Version {SITE.version} beta</p>
      </aside>

      <header className="sticky top-0 z-40 border-b border-border bg-[#080d15]/95 backdrop-blur lg:hidden">
        <div className="flex h-14 items-center justify-between px-4">
          <Link
            href="/"
            className="flex items-center gap-2 text-sm font-semibold text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          >
            <LogoMark className="h-5 w-5 text-accent" />
            {SITE.name}
          </Link>
          <span className="font-mono text-[9px] uppercase tracking-[0.18em] text-muted">Security Console</span>
        </div>
        <nav aria-label="Application navigation" className="overflow-x-auto border-t border-border px-3 py-2">
          <div className="flex w-max gap-1">
            <NavigationItems />
          </div>
        </nav>
      </header>
    </>
  );
}
