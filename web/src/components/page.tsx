import { useEffect, useRef, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { ChevronRight } from "lucide-react";
import { t } from "@/i18n";
import { cn } from "./ui";

let pageSeen = false;

export function usePageTitle(title: string): void {
  useEffect(() => {
    document.title = `${title} · ${t("app.title.suffix")}`;
  }, [title]);
}

/** The page heading. It takes focus when the page opens so that screen readers announce where the person is. */
export function PageHeader({ title, intro, actions, crumbs }: { title: string; intro?: ReactNode; actions?: ReactNode; crumbs?: { to: string; label: string }[] }) {
  const ref = useRef<HTMLHeadingElement>(null);
  usePageTitle(title);
  useEffect(() => {
    // Move focus to the heading when the person navigates inside the console, so that a screen reader announces the new
    // page. On the first page load focus stays at the top, so that the skip link is the first thing Tab reaches.
    if (pageSeen) ref.current?.focus({ preventScroll: true });
    pageSeen = true;
  }, [title]);
  return (
    <header className="mb-6">
      {crumbs?.length ? (
        <nav aria-label={t("nav.breadcrumb")} className="mb-2">
          <ol className="flex flex-wrap items-center gap-1 text-caption text-muted-foreground">
            {crumbs.map((c) => (
              <li key={c.to} className="flex items-center gap-1">
                <Link to={c.to} className="underline-offset-2 hover:underline">
                  {c.label}
                </Link>
                <ChevronRight className="size-3" aria-hidden />
              </li>
            ))}
          </ol>
        </nav>
      ) : null}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 ref={ref} tabIndex={-1} className="text-display font-semibold break-words">
            {title}
          </h1>
          {intro ? <p className="mt-1 max-w-3xl text-body text-muted-foreground">{intro}</p> : null}
        </div>
        {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
    </header>
  );
}

export function Tabs({ items, label }: { items: { to: string; label: string; end?: boolean; hidden?: boolean }[]; label: string }) {
  return (
    <nav aria-label={label} className="mb-5 overflow-x-auto border-b border-border">
      <ul className="flex min-w-max gap-1">
        {items
          .filter((i) => !i.hidden)
          .map((i) => (
            <li key={i.to}>
              <TabLink to={i.to} end={i.end}>
                {i.label}
              </TabLink>
            </li>
          ))}
      </ul>
    </nav>
  );
}

import { NavLink } from "react-router-dom";
function TabLink({ to, end, children }: { to: string; end?: boolean; children: ReactNode }) {
  return (
    <NavLink
      to={to}
      end={end}
      className={({ isActive }) => cn("-mb-px inline-flex h-10 items-center border-b-2 px-3 text-body font-medium", isActive ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground")}
    >
      {children}
    </NavLink>
  );
}

export function Section({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn("grid gap-5", className)}>{children}</div>;
}
