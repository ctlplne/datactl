import { SealedName } from "@/components/SealedName";
import { Score, WhoChips } from "@/components/exposureBits";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Circle } from "lucide-react";
import { Link } from "react-router-dom";
import { useSession } from "@/auth/session";
import { Banner, ErrorState, NeedsRole, PageSkeleton } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { Badge, Button, Card, CardBody, CardHeader, Num, linkButtonClass } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { formatNumber } from "@/lib/format";
import { t, tn } from "@/i18n";
import { className } from "@/lib/format";
import { TierBadge, labelFor } from "@/components/data";

function Stat({ label, value, help, to }: { label: string; value: number | string; help?: string; to?: string }) {
  const inner = (
    <>
      <p className="text-data text-muted-foreground">{label}</p>
      <p className="mt-1 text-display font-semibold tabular-nums">{typeof value === "number" ? formatNumber(value) : value}</p>
      {help ? <p className="mt-1 text-caption text-muted-foreground">{help}</p> : null}
    </>
  );
  return to ? (
    <Link to={to} className="block rounded-panel border border-border bg-card p-4 hover:border-primary/60">
      {inner}
    </Link>
  ) : (
    <div className="rounded-panel border border-border bg-card p-4">{inner}</div>
  );
}

const tierOrder = ["restricted", "confidential", "internal", "public"] as const;
const tierBar: Record<string, string> = { restricted: "bg-risk-critical", confidential: "bg-risk-medium", internal: "bg-info", public: "bg-muted-foreground" };

/** Where the platform administrator finds the backups, and the restore while the installation is held. */
function HomeHeld() {
  const { can } = useSession();
  const q = useQuery({ queryKey: ["installation"], queryFn: () => api.get<Schemas["Installation"]>("/api/v1/installation"), enabled: can("platform.settings"), refetchInterval: 30_000 });
  const b = useQuery({ queryKey: ["backups"], queryFn: () => api.get<Schemas["Backups"]>("/api/v1/backups"), enabled: can("platform.health"), refetchInterval: 60_000 });
  return (
    <>
      {q.isEnabled && q.error ? <Unavailable title={t("home.restoreUnknown")} retry={q.refetch} /> : null}
      {b.isEnabled && b.error ? <Unavailable title={t("home.backupUnknown")} retry={b.refetch} /> : null}
      {q.isEnabled && q.data?.held ? <Banner tone="caution" title={t("rs.title")} actions={<Link to="/settings/restore" className={linkButtonClass("primary", "sm")}>{t("held.bannerLink")}</Link>}>{t("held.homeBody")}</Banner> : null}
      {b.isEnabled && b.data && !b.data.protected ? <Banner tone="bad" title={t("bk.unprotected")} actions={<Link to="/settings/backups" className={linkButtonClass("secondary", "sm")}>{t("bk.title")}</Link>}>{b.data.problems[0] ?? t("bk.unprotectedBody")}</Banner> : null}
    </>
  );
}

function Unavailable({ title, retry }: { title: string; retry: () => void }) {
  return <Banner tone="caution" title={title} actions={<Button size="sm" onClick={() => retry()}>{t("home.retry")}</Button>} />;
}

function NeedsYou() {
  const { can } = useSession();
  const cases = useQuery({ queryKey: ["cases-waiting"], queryFn: () => api.get<Page<unknown>>("/api/v1/cases", { mine: true, state: "unfinished", limit: 100 }), refetchInterval: 30_000 });
  const owners = useQuery({ queryKey: ["owners-waiting"], queryFn: () => api.get<Page<unknown>>("/api/v1/stewardships", { user: "me", status: "proposed", limit: 100 }), refetchInterval: 30_000 });
  const changes = useQuery({ queryKey: ["changes-proposed"], enabled: can("changes.approve"), queryFn: () => api.get<Page<unknown>>("/api/v1/changes", { state: "proposed", limit: 100 }), refetchInterval: 30_000 });
  const approvals = useQuery({ queryKey: ["approvals-asked"], enabled: can("changes.approve") && can("access.read"), queryFn: () => api.get<Page<unknown>>("/api/v1/access-approvals", { state: "asked", limit: 100 }), refetchInterval: 30_000 });
  const channels = useQuery({ queryKey: ["channels-failing"], enabled: can("settings.manage"), queryFn: () => api.get<Schemas["NotifyOverview"]>("/api/v1/notify/overview"), refetchInterval: 30_000 });
  const reviews = useQuery({ queryKey: ["/api/v1/review-items", "waiting"], queryFn: () => api.get<Page<unknown>>("/api/v1/review-items", { state: "open", limit: 100 }), refetchInterval: 30_000 });
  const rows = [
    { key: "cases", query: cases, to: "/cases?mine=true" },
    { key: "owners", query: owners, to: "/ownership" },
    { key: "reviews", query: reviews, to: "/reviews" },
    { key: "changes", query: changes, to: "/changes?state=proposed" },
    { key: "approvals", query: approvals, to: "/approvals?state=asked" },
    { key: "channels", query: channels, to: "/settings/notifications" },
  ] as const;
  // Only completed checks can establish an empty queue. Keep successful
  // requests useful when a different service has failed.
  const enabled = rows.filter((r) => r.query.isEnabled);
  const failed = enabled.filter((r) => r.query.isError);
  const waiting = enabled.some((r) => r.query.isPending);
  const live = enabled.map((r) => {
    const data = r.query.isSuccess ? r.query.data : undefined;
    if (!data) return { ...r, n: 0, more: false };
    return "items" in data
      ? { ...r, n: data.items.length, more: !!data.next }
      : { ...r, n: data.channels.filter((c) => c.status === "failing").length, more: false };
  }).filter((r) => r.n > 0);
  return (
    <Card>
      <CardHeader title={t("home.me")} description={t("home.me.intro")} />
      <CardBody className="p-0">
        {failed.length ? <Unavailable title={t("home.me.failed")} retry={() => failed.forEach((r) => void r.query.refetch())} /> : null}
        {waiting ? <p role="status" aria-label={t("app.loading")} className="p-5 text-body">{t("home.me.waiting")}</p> : null}
        {!waiting && !failed.length && !live.length ? (
          <div className="p-5">
            <p className="flex items-center gap-2 text-body font-medium">
              <CheckCircle2 className="size-5 text-primary" aria-hidden />
              {t("home.me.none")}
            </p>
            <p className="mt-1 text-data text-muted-foreground">{t("home.me.noneBody")}</p>
          </div>
        ) : null}
        {live.length ? (
          <ul aria-label={t("home.me.list")}>
            {live.map((r) => (
              <li key={r.key} className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-4 last:border-0">
                <div className="min-w-0 flex-1">
                  <p className="text-body font-semibold">{tn(`home.me.${r.key}`, r.n)}</p>
                  {r.more ? <p className="text-data">{t("home.me.more")}</p> : null}
                  <p className="mt-0.5 text-data text-muted-foreground">{t(`home.me.${r.key}Why`)}</p>
                </div>
                <Link to={r.to} className={linkButtonClass("primary", "sm")}>{t(`home.me.${r.key}Action`)}</Link>
              </li>
            ))}
          </ul>
        ) : null}
      </CardBody>
    </Card>
  );
}

/** The five most exposed objects: where an analyst starts. */
function MostExposed() {
  const q = useQuery({ queryKey: ["/api/v1/exposure", "top"], queryFn: () => api.get<Schemas["PageExposureItem"]>("/api/v1/exposure", { limit: 5 }), refetchInterval: 30_000 });
  if (q.error) return <Unavailable title={t("home.exposureUnknown")} retry={q.refetch} />;
  if (!q.data?.items.length) return null;
  return (
    <Card>
      <CardHeader title={t("home.exposed")} actions={<Link to="/exposure" className={linkButtonClass("secondary", "sm")}>{t("home.exposed.all")}</Link>} />
      <CardBody className="p-0">
        <ol>
          {q.data.items.map((i) => (
            <li key={i.object_id} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-b border-border px-5 py-3 last:border-0">
              <div className="min-w-0 grow basis-56">
                <Link to={`/exposure/${i.object_id}`} className="font-medium text-primary underline-offset-2 hover:underline"><SealedName name={i.path} /></Link>
                <p><WhoChips item={i} /></p>
              </div>
              <div className="max-sm:[&>span]:flex max-sm:[&>span]:flex-wrap max-sm:[&>span]:items-center max-sm:[&>span]:gap-2">
                <Score item={i} />
              </div>
            </li>
          ))}
        </ol>
      </CardBody>
    </Card>
  );
}

export function Home() {
  const { can } = useSession();
  const q = useQuery({ queryKey: ["overview"], queryFn: () => api.get<Schemas["Overview"]>("/api/v1/overview"), refetchInterval: 30_000 });
  if (q.isPending) return <PageSkeleton />;
  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const o = q.data as Schemas["Overview"];
  const empty = o.coverage.sources === 0;
  const tiers = tierOrder.map((k) => ({ k, n: o.sensitive.by_tier[k] ?? 0 }));
  const tierTotal = tiers.reduce((a, b) => a + b.n, 0);
  return (
    <div className="grid gap-6">
      <PageHeader title={t("home.title")} intro={t("home.intro")} />
      {q.error ? <Banner tone="caution" actions={<Button size="sm" onClick={() => q.refetch()}>{t("action.retry")}</Button>}>{t("state.staleHome")}</Banner> : null}
      {empty ? <FirstSteps overview={o} /> : null}
      <HomeHeld />
      {can("access.read") ? <MostExposed /> : null}
      <NeedsYou />
      <Card>
        <CardHeader title={t("home.attention")} />
        <CardBody className="p-0">
          {o.attention.length === 0 ? (
            <div className="p-5">
              <p className="flex items-center gap-2 text-body font-medium">
                <CheckCircle2 className="size-5 text-primary" aria-hidden />
                {t("home.attention.none")}
              </p>
              <p className="mt-1 text-data text-muted-foreground">{t("home.attention.noneBody")}</p>
            </div>
          ) : (
            <ul>
              {o.attention.map((a) => (
                <li key={a.kind + a.link} className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-4 last:border-0">
                  <div className="flex min-w-0 grow basis-56 gap-3">
                    <AlertTriangle className={a.severity === "critical" || a.severity === "high" ? "mt-0.5 size-5 shrink-0 text-risk-critical" : "mt-0.5 size-5 shrink-0 text-caution"} aria-hidden />
                    <div className="min-w-0">
                      <p className="text-body font-semibold">
                        {a.title} <Badge tone={a.severity === "critical" || a.severity === "high" ? "bad" : "caution"}>{labelFor("severity", a.severity)}</Badge>
                      </p>
                      <p className="mt-0.5 text-data text-muted-foreground">{a.why}</p>
                    </div>
                  </div>
                  <Link to={a.link} className={linkButtonClass("secondary", "sm")}>
                    {a.action}
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </CardBody>
      </Card>

      {!empty ? (
        <>
          <section aria-labelledby="covered" className="grid gap-3">
            <div>
              <h2 id="covered" className="text-title font-semibold">{t("home.protected")}</h2>
              <p className="text-data text-muted-foreground">{t("home.protected.intro")}</p>
            </div>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Stat label={t("home.protected.sources")} value={o.coverage.sources} help={t("home.protected.activeSources", { n: o.coverage.active_sources })} to="/sources" />
              <Stat label={t("home.protected.inspected")} value={o.coverage.inspected} help={t("home.protected.withContent", { n: formatNumber(o.coverage.objects_with_content) })} to="/explore?view=objects&inspection=complete" />
              <Stat label={t("home.protected.notSeen")} value={o.coverage.not_seen} help={t("home.protected.notSeenHelp")} />
              <Stat label={t("home.protected.stale")} value={o.coverage.stale} help={t("home.protected.staleHelp")} to="/explore?view=objects&stale=true" />
            </div>
          </section>

          <Card>
            <CardHeader title={t("home.sensitive")} description={t("home.sensitive.intro")} />
            <CardBody className="grid gap-5">
              {o.sensitive.classes.length === 0 && tierTotal === 0 ? (
                <p className="text-body text-muted-foreground">{t("home.sensitive.none")}</p>
              ) : (
                <>
                  <div className="grid gap-3 sm:grid-cols-3">
                    <Stat label={t("home.sensitive.openFindings")} value={o.sensitive.open_findings} help={t("home.sensitive.openFindingsHelp")} to="/explore?view=findings&status=open" />
                    <Stat label={t("home.sensitive.unowned")} value={o.sensitive.unowned} to="/explore?view=objects&unowned=true" />
                  </div>
                  <div>
                    <h3 className="mb-2 text-data font-semibold">{t("home.sensitive.byTier")}</h3>
                    <div className="flex h-3 overflow-hidden rounded-full bg-muted" aria-hidden>
                      {tiers.map((x) => (x.n ? <div key={x.k} className={tierBar[x.k]} style={{ width: `${(x.n / tierTotal) * 100}%` }} /> : null))}
                    </div>
                    <ul aria-label={t("home.sensitive.byTierList")} className="mt-3 flex flex-wrap gap-x-6 gap-y-2">
                      {tiers.map((x) => (
                        <li key={x.k}>
                          <Link to={`/explore?view=objects&tier=${x.k}`} className="inline-flex items-center gap-2 text-data hover:underline">
                            <span className={`inline-block size-2.5 rounded-full ${tierBar[x.k]}`} aria-hidden />
                            {labelFor("tier", x.k)}: <Num>{formatNumber(x.n)}</Num>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <h3 className="mb-2 text-data font-semibold">{t("home.sensitive.classes")}</h3>
                    <ul className="grid gap-1 sm:grid-cols-2">
                      {o.sensitive.classes.slice(0, 10).map((c) => (
                        <li key={c.class}>
                          <Link to={`/explore?view=objects&class=${encodeURIComponent(c.class)}`} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 rounded-control px-2 py-1.5 text-data hover:bg-muted">
                            <span className="min-w-0 [overflow-wrap:anywhere]">{className(c.class)}</span>
                            <span className="flex shrink-0 items-center gap-2">
                              <TierBadge tier={c.tier} />
                              <Num>{tn("home.unknown.objects", c.objects)}</Num>
                            </span>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  </div>
                </>
              )}
            </CardBody>
          </Card>

          <Card>
            <CardHeader title={t("home.unknown")} description={t("home.unknown.intro")} />
            <CardBody className="p-0">
              {o.unknown.length === 0 ? (
                <p className="p-5 text-body text-muted-foreground">{t("home.unknown.none")}</p>
              ) : (
                <ul>
                  {o.unknown.map((u) => (
                    <li key={u.reason} className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-4 last:border-0">
                      <div className="min-w-0 flex-1">
                        <p className="text-body font-semibold">
                          {labelFor("inspection", u.reason)} <span className="font-normal text-muted-foreground">· {tn("home.unknown.objects", u.objects)}</span>
                        </p>
                        <p className="mt-0.5 text-data text-muted-foreground">{u.meaning}</p>
                      </div>
                      <Link to={u.link} className={linkButtonClass("secondary", "sm")}>
                        {t("action.open")}
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </CardBody>
          </Card>

          {can("findings.review") && o.sensitive.open_findings > 0 ? (
            <Banner tone="info" title={t("home.next.review")} actions={<Link to="/explore?view=findings&status=open" className={linkButtonClass("primary", "sm")}>{t("action.open")}</Link>}>
              {t("home.next.reviewBody")}
            </Banner>
          ) : null}
        </>
      ) : null}
    </div>
  );
}

function FirstSteps({ overview }: { overview: Schemas["Overview"] }) {
  const { can } = useSession();
  const policies = useQuery({ queryKey: ["first-policies"], queryFn: () => api.get<Page<Schemas["PolicySet"]>>("/api/v1/policies", { limit: 1 }), enabled: can("policies.read") });
  const agents = useQuery({ queryKey: ["first-agents"], queryFn: () => api.get<Page<Schemas["Agent"]>>("/api/v1/agents", { limit: 1 }), enabled: can("agents.read") });
  const steps = [
    { key: "source", to: "/sources/new", perm: "sources.manage", done: overview.coverage.sources > 0 },
    { key: "scan", to: "/sources", perm: "sources.scan", done: overview.coverage.objects_with_content > 0 },
    { key: "review", to: "/explore", perm: "findings.review", done: false },
    { key: "policy", to: "/policies/new", perm: "policies.author", done: (policies.data?.items.length ?? 0) > 0 },
    { key: "agent", to: "/gateway/agents", perm: "agents.manage", done: (agents.data?.items.length ?? 0) > 0 },
  ] as const;
  return (
    <Card>
      <CardHeader title={t("home.firstSteps")} description={t("home.firstSteps.intro")} />
      <CardBody className="p-0">
        <ol aria-label={t("home.stepsList")}>
          {steps.map((s, i) => {
            const title = t(`home.step.${s.key}`);
            const body = t(`home.step.${s.key}Body`);
            const ok = can(s.perm);
            return (
              <li key={s.key} className="flex flex-wrap items-start gap-3 border-b border-border px-5 py-4 last:border-0">
                {s.done ? <CheckCircle2 className="mt-0.5 size-5 shrink-0 text-primary" aria-hidden /> : <Circle className="mt-0.5 size-5 shrink-0 text-muted-foreground" aria-hidden />}
                <div className="min-w-0 flex-1">
                  <p className="text-body font-semibold">
                    {i + 1}. {title} <span className="sr-only">{s.done ? t("home.step.done") : t("home.step.todo")}</span>
                  </p>
                  <p className="mt-0.5 text-data text-muted-foreground">{body}</p>
                  {!ok ? <div className="mt-1"><NeedsRole permission={s.perm} /></div> : null}
                </div>
                {ok && !s.done ? (
                  <Link to={s.to} className={linkButtonClass(i === 0 || steps[i - 1].done ? "primary" : "secondary", "sm")}>
                    {t("home.step.go")}
                  </Link>
                ) : null}
              </li>
            );
          })}
        </ol>
      </CardBody>
    </Card>
  );
}


