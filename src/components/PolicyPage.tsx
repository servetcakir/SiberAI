import Link from "next/link";
import type { ReactNode } from "react";
import { Footer } from "@/components/Footer";
import { LogoMark } from "@/components/LogoMark";
import { SITE } from "@/lib/constants";

export function PolicyLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} className="text-accent underline underline-offset-4 hover:text-foreground">
      {children}
    </a>
  );
}

export function PolicyPage({ title, updated, children }: { title: string; updated: string; children: ReactNode }) {
  return (
    <>
      <header className="border-b border-border/60 px-6 py-5">
        <div className="mx-auto max-w-3xl">
          <Link href="/" className="inline-flex items-center gap-2.5 font-semibold text-foreground">
            <LogoMark className="h-5 w-5 text-accent" />
            {SITE.name}
          </Link>
        </div>
      </header>
      <main className="px-6 py-16">
        <div className="mx-auto max-w-3xl">
          <h1 className="text-3xl font-semibold tracking-tight text-foreground sm:text-4xl">{title}</h1>
          <p className="mt-3 text-sm text-muted">Last updated: {updated}</p>
          <div className="mt-10 space-y-10 leading-relaxed text-muted">{children}</div>
        </div>
      </main>
      <Footer />
    </>
  );
}

export function PolicySection({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h2 className="text-xl font-semibold text-foreground">{title}</h2>
      <div className="mt-3 space-y-3">{children}</div>
    </section>
  );
}
