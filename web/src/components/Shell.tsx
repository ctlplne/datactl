
import { SsoError } from "@/components/SsoError";
import { Activity as ActivityIcon, Flame, ListChecks, Bot, Boxes, ClipboardList, FileCheck2, GitPullRequest, Home, KeyRound, Lock, LogOut, Mail, Menu, Network, ScrollText, Search, Settings, ShieldCheck, Tags, UserCheck, Users, X, UserRound } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { useSession } from "@/auth/session";
import { api } from "@/lib/api";
import { t } from "@/i18n";
import { InboxBell } from "./InboxBell";
import { Wordmark } from "./Brand";
import { HeldBanner } from "./Held";
import { ErrorBoundary } from "./ErrorBoundary";
import { Banner } from "./feedback";
import { ThemeToggle } from "./ThemeToggle";
import { Button, cn } from "./ui";

interface NavItem {
  to: string;
  label: string;
  icon: typeof Home;
  /** Any one of these lets the person use the area. Empty means everyone who is signed in. */
  needs: string[];
  end?: boolean;
}

export const navItems: NavItem[] = [
  { to: "/", label: t("nav.home"), icon: Home, needs: [], end: true },
  { to: "/exposure", label: t("nav.exposure"), icon: Flame, needs: ["access.read"] },
  { to: "/explore", label: t("nav.explore"), icon: Search, needs: ["inventory.read"] },
  { to: "/sources", label: t("nav.sources"), icon: Boxes, needs: ["sources.read"] },
  { to: "/principals", label: t("nav.access"), icon: KeyRound, needs: ["access.read"] },
  { to: "/cases", label: t("nav.cases"), icon: ClipboardList, needs: [] },
  { to: "/ownership", label: t("nav.ownership"), icon: UserCheck, needs: [] },
  { to: "/ai", label: t("nav.ai"), icon: Bot, needs: ["ai.read"] },
  { to: "/reviews", label: t("nav.reviews"), icon: ListChecks, needs: [] },
  { to: "/activity", label: t("nav.activity"), icon: ActivityIcon, needs: ["activity.read"] },
  { to: "/mail", label: t("nav.mail"), icon: Mail, needs: ["mail.read"] },
  { to: "/changes", label: t("nav.changes"), icon: GitPullRequest, needs: ["changes.read"] },
  { to: "/policies", label: t("nav.policies"), icon: ShieldCheck, needs: ["policies.read"] },
  { to: "/gateway", label: t("nav.gateway"), icon: Network, needs: ["policies.read", "agents.read", "decisions.read"] },
  { to: "/classification", label: t("nav.classification"), icon: Tags, needs: ["inventory.read"] },
  { to: "/people", label: t("nav.people"), icon: Users, needs: ["users.read", "services.read"] },
  { to: "/audit", label: t("nav.audit"), icon: ScrollText, needs: ["audit.read"] },
  { to: "/evidence", label: t("nav.evidence"), icon: FileCheck2, needs: ["evidence.export"] },
  { to: "/settings", label: t("nav.settings"), icon: Settings, needs: ["settings.manage", "platform.health", "platform.settings", "audit.read", "tenant.export", "export.manage"] },
];

export function allowed(item: NavItem, can: (p: string) => boolean): boolean {
  return item.needs.length === 0 || item.needs.some(can);
}

/** How many changes still need a person, shown next to Changes in the navigation. */
function OpenCount() {
  const q = useQuery({ queryKey: ["changes-open"], queryFn: () => api.get<{ items: unknown[]; next?: string }>("/api/v1/changes", { state: "open", limit: 100 }), refetchInterval: 30_000, staleTime: 10_000 });
  const n = q.data?.items.length ?? 0;
  if (!n) return null;
  return (
    <span className="rounded-full bg-primary px-1.5 text-caption font-semibold text-primary-foreground">
      {q.data?.next ? "99+" : n}
      <span className="sr-only"> {t("nav.changesOpen", { n: q.data?.next ? "99+" : n })}</span>
    </span>
  );
}

/** How many cases wait for this person: the ones where they are the one who is expected to act. */
function CasesWaiting() {
  const q = useQuery({ queryKey: ["cases-waiting"], queryFn: () => api.get<{ items: unknown[]; next?: string }>("/api/v1/cases", { mine: true, state: "unfinished", limit: 100 }), refetchInterval: 30_000, staleTime: 10_000 });
  const n = q.data?.items.length ?? 0;
  if (!n) return null;
  return (
    <span className="rounded-full bg-primary px-1.5 text-caption font-semibold text-primary-foreground">
      {q.data?.next ? "99+" : n}
      <span className="sr-only"> {t("nav.casesWaiting", { n: q.data?.next ? "99+" : n })}</span>
    </span>
  );
}

function Nav({ onNavigate }: { onNavigate?: () => void }) {
  const { can } = useSession();
  return (
    <nav aria-label={t("nav.label")} className="grid gap-0.5 px-3">
      {navItems.map((i) => {
        const ok = allowed(i, can);
        return (
          <NavLink
            key={i.to}
            to={i.to}
            end={i.end}
            onClick={onNavigate}
            title={ok ? undefined : t("nav.locked")}
            className={({ isActive }) =>
              cn(
                "flex h-10 items-center gap-3 rounded-control px-3 text-body font-medium text-sidebar-foreground hover:bg-sidebar-hover",
                isActive && "bg-sidebar-active text-foreground",
              )
            }
          >
            <i.icon className="size-[18px] shrink-0" aria-hidden />
            <span className="flex-1">{i.label}</span>
            {i.to === "/changes" && ok ? <OpenCount /> : null}
            {i.to === "/cases" ? <CasesWaiting /> : null}
            {!ok ? (
              <>
                <Lock className="size-3.5" aria-hidden />
                <span className="sr-only">{t("nav.locked")}</span>
              </>
            ) : null}
          </NavLink>
        );
      })}
    </nav>
  );
}

function AccountMenu() {
  const { session, end } = useSession();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const nav = useNavigate();
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);
  const items: { to: string; label: string }[] = [
    { to: "/account", label: t("account.menu.profile") },
    { to: "/account/password", label: t("account.menu.password") },
    { to: "/account/factor", label: t("account.menu.factor") },
    { to: "/account/contacts", label: t("ct.title") },
    { to: "/account/sessions", label: t("account.menu.sessions") },
    { to: "/account/tokens", label: t("account.menu.tokens") },
    { to: "/account/appearance", label: t("account.menu.appearance") },
  ];
  return (
    <div ref={ref} className="relative">
      <Button variant="ghost" aria-haspopup="true" aria-expanded={open} aria-controls="account-menu" onClick={() => setOpen(!open)}>
        <UserRound className="size-4" aria-hidden />
        <span className="sr-only sm:not-sr-only sm:max-w-32 sm:truncate">{session?.user.name}</span>
      </Button>
      {open ? (
        <div id="account-menu" role="group" aria-label={t("account.menu")} className="absolute right-0 z-30 mt-1 w-64 rounded-panel border border-border bg-card p-1.5 shadow-lg">
          <div className="border-b border-border px-3 py-2">
            <p className="truncate text-data font-medium">{session?.user.name}</p>
            <p className="truncate text-caption text-muted-foreground">{session?.user.email}</p>
            <p className="truncate text-caption text-muted-foreground">{t("account.org", { name: session?.tenant.name ?? "" })}</p>
          </div>
          <ul className="py-1">
            {items.map((i) => (
              <li key={i.to}>
                <Link to={i.to} onClick={() => setOpen(false)} className="flex h-9 items-center rounded-control px-3 text-body hover:bg-muted">
                  {i.label}
                </Link>
              </li>
            ))}
          </ul>
          <button
            type="button"
            onClick={async () => {
              try {
                await api.del("/api/v1/session");
              } catch {
                /* the session may already be gone */
              }
              end();
              nav("/signin", { replace: true });
            }}
            className="flex h-9 w-full items-center gap-2 rounded-control border-t border-border px-3 text-body hover:bg-muted"
          >
            <LogOut className="size-4" aria-hidden />
            {t("action.signOut")}
          </button>
        </div>
      ) : null}
    </div>
  );
}

export function Shell(): ReactNode {
  const [menu, setMenu] = useState(false);
  const loc = useLocation();
  const ssoError = new URLSearchParams(loc.search).get("sso_error");
  const online = useOnline();
  useEffect(() => setMenu(false), [loc.pathname]);
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[15rem_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-control focus:bg-card focus:px-3 focus:py-2">
        {t("app.skip")}
      </a>
      <aside className="hidden border-r border-border bg-sidebar lg:block">
        <div className="sticky top-0 flex h-screen flex-col gap-4 overflow-y-auto py-5">
          <div className="px-6">
            <Link to="/" aria-label={t("nav.brandHome")}>
              <Wordmark />
            </Link>
          </div>
          <Nav />
        </div>
      </aside>
      <div className="min-w-0">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-2 border-b border-border bg-background/95 px-3 backdrop-blur sm:px-6">
          <div className="flex items-center gap-2 lg:hidden">
            <Button variant="ghost" size="sm" aria-label={t("nav.openMenu")} aria-expanded={menu} aria-controls="mobile-nav" onClick={() => setMenu(true)}>
              <Menu className="size-5" aria-hidden />
            </Button>
            <Link to="/" aria-label={t("nav.brandHome")}>
              <Wordmark size={24} />
            </Link>
          </div>
          <div className="ml-auto flex items-center gap-1">
            <InboxBell />
            <ThemeToggle />
            <AccountMenu />
          </div>
        </header>
        {menu ? (
          <div id="mobile-nav" className="fixed inset-0 z-40 lg:hidden" role="dialog" aria-modal="true" aria-label={t("nav.label")}>
            <button type="button" aria-label={t("nav.closeMenu")} className="absolute inset-0 bg-black/45" onClick={() => setMenu(false)} />
            <div className="absolute inset-y-0 left-0 flex w-72 max-w-[85vw] flex-col gap-4 overflow-y-auto bg-sidebar py-4 shadow-xl">
              <div className="flex items-center justify-between px-5">
                <Wordmark />
                <Button variant="ghost" size="sm" aria-label={t("nav.closeMenu")} onClick={() => setMenu(false)}>
                  <X className="size-5" aria-hidden />
                </Button>
              </div>
              <Nav onNavigate={() => setMenu(false)} />
            </div>
          </div>
        ) : null}
        <main id="main" className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6 sm:py-8">
          <HeldBanner />
          {ssoError ? <div className="mb-4"><SsoError code={ssoError} /></div> : null}
          {!online ? (
            <div className="mb-4">
              <Banner tone="caution">{t("state.offline")}</Banner>
            </div>
          ) : null}
          <ErrorBoundary resetKey={loc.pathname}>
            <Outlet />
          </ErrorBoundary>
        </main>
      </div>
    </div>
  );
}

function useOnline(): boolean {
  const [on, setOn] = useState(() => navigator.onLine);
  useEffect(() => {
    const up = () => setOn(true);
    const down = () => setOn(false);
    window.addEventListener("online", up);
    window.addEventListener("offline", down);
    return () => {
      window.removeEventListener("online", up);
      window.removeEventListener("offline", down);
    };
  }, []);
  return on;
}


