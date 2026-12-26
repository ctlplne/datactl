import { KindSelect } from "@/components/KindSelect";
import { Unconfirmed } from "@/components/Unconfirmed";
import { PrincipalMarks } from "@/components/PrincipalMarks";
import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { ArrowRight } from "lucide-react";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, Time, labelFor, type Column } from "@/components/data";
import { Dialog } from "@/components/Dialog";
import { Banner, Denied, EmptyState, ErrorState, NeedsRole, PageSkeleton, InlineError } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { Badge, Button, Card, CardBody, CardHeader, Field, Input, Select, Textarea } from "@/components/ui";
import { ApiError, api, type Schemas } from "@/lib/api";
import { useGet, useList } from "@/lib/query";
import { AskApprovalDialog } from "./Approvals";
import { t, tn } from "@/i18n";


type Reader = Schemas["AccessReader"];
const actions = ["read", "write", "delete", "admin", "share", "list"] as const;
const states = ["allowed", "limited", "possible", "blocked"] as const;

export function stateTone(s: string): "good" | "caution" | "bad" | "neutral" | "info" {
  return s === "allowed" ? "bad" : s === "limited" ? "caution" : s === "possible" ? "info" : "neutral";
}
export function AccessState({ state }: { state: string }) {
  return <Badge tone={stateTone(state)}>{labelFor("oa.state", state)}</Badge>;
}

export function ObjectAccess({ objectId }: { objectId: string }) {
  const [params, setParams] = useSearchParams();
  const action = params.get("action") ?? "read";
  const state = params.get("state") ?? "";
  const kind = params.get("kind") ?? "";
  const list = useList<Reader>(`/api/v1/objects/${objectId}/access`, { action, state, kind });
  const meta = useGet<Schemas["ObjectAccess"]>(`/api/v1/objects/${objectId}/access`, { action, state, kind, limit: 1 });
  const set = (k: string, v: string) => {
    const n = new URLSearchParams(params);
    if (v) n.set(k, v);
    else n.delete(k);
    setParams(n, { replace: true });
  };
  const cols: Column<Reader>[] = [
    {
      key: "who",
      header: t("oa.col.who"),
      sticky: true,
      cell: (r) => (
        <div className="min-w-40">
          <Link to={`/explore/objects/${objectId}/access/${encodeURIComponent(r.principal.id)}?action=${action}`} className="font-medium text-primary underline-offset-2 hover:underline">
            {r.principal.name}
          </Link>
          <p className="text-caption text-muted-foreground">{labelFor("oa.kind", r.principal.kind)}{r.principal.email ? ` · ${r.principal.email}` : ""}</p>
          <PrincipalMarks p={r.principal} />
        </div>
      ),
    },
    { key: "state", header: t("oa.col.state"), cell: (r) => <AccessState state={r.state} /> },
    { key: "why", header: t("oa.col.why"), cell: (r) => <div className="max-w-md">{r.summary}{r.approval ? <p className="mt-1"><Badge tone="good">{t("ap.reader", { until: new Date(r.approval.until).toLocaleDateString(), name: r.approval.approved_by, reason: r.approval.reason })}</Badge></p> : null}{r.columns?.length ? <p className="text-caption text-muted-foreground">{r.columns.join(", ")}</p> : null}{r.conditions?.length ? <p className="text-caption text-muted-foreground">{r.conditions.join("; ")}</p> : null}</div> },
    { key: "paths", header: t("oa.col.paths"), hideBelow: "md", cell: (r) => tn("oa.paths", r.paths) },
    { key: "since", header: t("oa.col.since"), hideBelow: "lg", cell: (r) => <Time value={r.since} /> },
    { key: "used", header: t("oa.col.used"), hideBelow: "lg", cell: (r) => <Time value={r.last_used} /> },
  ];
  const info = meta.data;
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("oa.intro")}</p>
      {info?.collected_at ? <p className="text-data text-muted-foreground">{t("oa.asOf", { when: new Date(info.collected_at).toLocaleString() })}</p> : null}
      <Unconfirmed since={info?.unconfirmed_since} />
      {info?.everybody ? <Banner tone="bad">{t("oa.everybody")}</Banner> : null}
      {info && !info.collected_at && info.items.length === 0 ? <Banner tone="caution">{t("oa.notRead")}</Banner> : null}
      {info?.limits.length ? (
        <Banner tone="info" title={t("oa.limits")}>
          <ul className="list-disc pl-5">{info.limits.map((l) => <li key={l}>{l}</li>)}</ul>
        </Banner>
      ) : null}
      <Card>
        <form role="search" className="grid gap-3 border-b border-border p-4 sm:grid-cols-3" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("oa.filter.action")}>{(p) => <Select {...p} value={action} onChange={(e) => set("action", e.target.value)}>{actions.map((a) => <option key={a} value={a}>{t(`oa.action.${a}`)}</option>)}</Select>}</Field>
          <Field label={t("oa.filter.state")}>{(p) => <Select {...p} value={state} onChange={(e) => set("state", e.target.value)}><option value="">{t("filter.any")}</option>{states.map((a) => <option key={a} value={a}>{t(`oa.state.${a}`)}</option>)}</Select>}</Field>
          <KindSelect label={t("oa.filter.kind")} value={kind} onChange={(v) => set("kind", v)} />
          {info ? (
            <p className="text-data text-muted-foreground sm:col-span-3">
              {Object.entries(info.counts).map(([k, n]) => (k.startsWith("kind.") ? `${labelFor("oa.kind", k.slice(5))}: ${n}` : `${n} ${labelFor("oa.state", k).toLowerCase()}`)).join(" · ")}
            </p>
          ) : null}
        </form>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(r) => r.principal.id}
          caption={t("oa.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={<EmptyState title={t("oa.empty")}>{t("oa.emptyBody")}</EmptyState>}
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
    </div>
  );
}

/** One way to the object, written as a chain from the account to the grant. */
function Chain({ path, who }: { path: Schemas["AccessPath"]; who: string }) {
  const nodes: ReactNode[] = [<strong key="w">{who}</strong>];
  path.steps.forEach((s, i) => {
    nodes.push(
      <span key={`a${i}`} className="inline-flex items-center gap-1 text-muted-foreground">
        <ArrowRight className="size-3.5" aria-hidden />
        {s.inherits ? t("ex.chain.inherits") : t("ex.chain.noInherit")}
        {s.condition ? ` (${t("ex.chain.condition", { condition: s.condition })})` : ""}
      </span>,
      <strong key={`n${i}`}>{s.group.name} <PrincipalMarks p={s.group} /></strong>,
    );
  });
  const g = path.grant;
  nodes.push(
    <span key="g" className="inline-flex items-center gap-1 text-muted-foreground">
      <ArrowRight className="size-3.5" aria-hidden />
      {path.steps.length ? t("ex.chain.grant", { grant: g.native, on: g.on }) : t("ex.chain.direct", { grant: g.native, on: g.on })}
    </span>,
  );
  return (
    <div>
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-body">{nodes}</p>
      {g.columns?.length ? <p className="text-caption text-muted-foreground">{t("ex.chain.columns", { columns: g.columns.join(", ") })}</p> : null}
      {g.condition ? <p className="text-caption text-muted-foreground">{t("ex.chain.condition", { condition: g.condition })}</p> : null}
      <p className="text-caption text-muted-foreground">{t("ex.chain.since", { when: new Date(g.since).toLocaleDateString() })}</p>
    </div>
  );
}

function PathList({ paths, who }: { paths: Schemas["AccessPath"][]; who: string }) {
  return (
    <ol className="grid gap-3">
      {paths.map((p, i) => (
        <li key={i} className="rounded-control border border-border p-3">
          <p className="mb-1 flex flex-wrap items-center gap-2 text-data font-semibold">
            {t("ex.path", { n: i + 1 })} <AccessState state={p.state} />
          </p>
          <Chain path={p} who={who} />
          {p.why ? <p className="mt-1 text-data">{p.why}</p> : null}
          {p.limits?.length ? <ul className="mt-1 list-disc pl-5 text-caption text-muted-foreground">{p.limits.map((l) => <li key={l}>{l}</li>)}</ul> : null}
          {p.open?.length ? <ul className="mt-1 list-disc pl-5 text-caption text-muted-foreground">{p.open.map((l) => <li key={l}>{l}</li>)}</ul> : null}
        </li>
      ))}
    </ol>
  );
}

export function AccessExplanation() {
  const { id = "", principal = "" } = useParams();
  const [params] = useSearchParams();
  const action = params.get("action") ?? "read";
  const { can } = useSession();
  const q = useGet<Schemas["AccessExplanation"]>(can("access.read") ? `/api/v1/objects/${id}/access/${encodeURIComponent(principal)}` : null, { action });
  const [proposing, setProposing] = useState<number | null>(null);
  const [asking, setAsking] = useState(false);
  const existing = useGet<{ items: Schemas["AccessApproval"][] }>(can("access.read") ? "/api/v1/access-approvals" : null, { object: id, principal });
  if (!can("access.read")) return <Denied permission="access.read" />;
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const e = q.data;
  const who = e.principal.name;
  const anyPossible = e.fixes.some((f) => f.possible);
  return (
    <div className="grid gap-5">
      <PageHeader title={t("ex.title", { who, path: e.path })} intro={e.summary} crumbs={[{ to: `/explore/objects/${id}?tab=access`, label: t("ex.back") }]} actions={<AccessState state={e.state} />} />
      <Unconfirmed since={e.unconfirmed_since} />
      <PrincipalMarks p={e.principal} explain />
      <Card>
        <CardHeader title={t("ex.paths")} description={t(`oa.action.${action as "read"}`)} />
        <CardBody className="grid gap-4">
          {e.paths.length ? <PathList paths={e.paths} who={who} /> : <p className="text-body text-muted-foreground">{t("ex.paths.none")}</p>}
          {e.denials.length ? (
            <div>
              <h3 className="text-data font-semibold">{t("ex.denials")}</h3>
              <p className="mb-2 text-caption text-muted-foreground">{t("ex.denials.help")}</p>
              <PathList paths={e.denials} who={who} />
            </div>
          ) : null}
          {e.limits.length ? (
            <Banner tone="info" title={t("ex.limits")}>
              <p className="text-data">{t("ex.limits.help")}</p>
              <ul className="list-disc pl-5">{e.limits.map((l) => <li key={l}>{l}</li>)}</ul>
            </Banner>
          ) : null}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("ex.fixes")} description={e.fixes.length ? t("ex.fixes.intro") : undefined} />
        <CardBody className="grid gap-4">
          {e.fixes.length === 0 || !anyPossible ? (
            <Banner tone="caution" title={t("ex.fixes.none")}>
              <p>{t("ex.fixes.noneWhy")}</p>
              <p>{t("ex.fixes.noneNext")}</p>
            </Banner>
          ) : null}
          {e.fixes.map((f, i) => (
            <section key={i} aria-label={t("ex.fix.option", { n: i + 1 })} className="rounded-panel border border-border p-4">
              <h3 className="flex flex-wrap items-center gap-2 text-title font-semibold">
                {t("ex.fix.option", { n: i + 1 })} {i === 0 && f.possible ? <Badge tone="good">{t("ex.fix.least")}</Badge> : null}
                {!f.possible ? <Badge tone="bad">{t("ex.fix.impossible")}</Badge> : null}
              </h3>
              <p className="mt-2 text-data font-medium">{t("ex.fix.steps")}</p>
              <ul className="mt-1 grid gap-1.5">
                {f.steps.map((s) => (
                  <li key={s.id} className="flex flex-wrap items-start gap-2 text-body">
                    <Badge>{t(`ex.fix.step.${s.kind}`)}</Badge>
                    <span className="min-w-0 flex-1">{s.text}{!s.possible ? <span className="block text-caption text-destructive">{t("ex.fix.impossibleWhy")}</span> : null}</span>
                  </li>
                ))}
              </ul>
              <p className="mt-3 text-data font-medium">{t("ex.fix.others")}</p>
              {f.others.length ? (
                <>
                  <p className="text-data">{t("ex.fix.othersSome", { n: f.others.length })}</p>
                  <ul className="mt-1 flex flex-wrap gap-1.5">{f.others.map((o) => <li key={o.id}><Badge tone="caution">{o.name}</Badge> <PrincipalMarks p={o} /></li>)}</ul>
                </>
              ) : (
                <p className="text-data">{t("ex.fix.othersNone")}</p>
              )}
              <p className="mt-2 text-data">{t("ex.fix.keeps", { n: f.keeps })}</p>
              {f.impact ? (
                <div className="mt-2 text-data">
                  <p>{t("ex.fix.impactLine", { identities: f.impact.identities, objects: f.impact.objects, total: f.impact.total })}</p>
                  {!f.impact.complete ? <p className="text-caution">{t("ex.fix.impactPartial", { examined: f.impact.examined })}</p> : null}
                  {f.impact.losses.length ? (
                    <details className="mt-1">
                      <summary className="cursor-pointer text-primary">{t("ex.fix.impactLosses")}</summary>
                      <ul className="mt-1 list-disc pl-5">{f.impact.losses.slice(0, 20).map((l, k) => <li key={k}>{t("ex.fix.impactLoss", { who: l.principal.name, path: l.path, before: l.before, after: l.after })}</li>)}</ul>
                    </details>
                  ) : null}
                </div>
              ) : null}
              <div className="mt-3">
                {can("changes.propose") ? (
                  <Button variant="primary" disabled={!f.possible} onClick={() => setProposing(i)}>
                    {t("ex.fix.propose")}
                  </Button>
                ) : (
                  <NeedsRole permission="changes.propose" />
                )}
              </div>
            </section>
          ))}
        </CardBody>
      </Card>
      {e.state !== "none" ? (
        <Card>
          <CardHeader title={t("ap.ask.button")} />
          <CardBody className="grid gap-3">
            {(() => {
              const live = (existing.data?.items ?? []).find((a) => a.action === action && (a.state === "asked" || a.state === "approved"));
              return live ? (
                <p className="text-body">{live.state === "asked" ? t("ap.ask.existing.asked") : t("ap.ask.existing.approved", { until: new Date(live.until).toLocaleDateString() })}</p>
              ) : (
                <p className="text-body text-muted-foreground">{t("ap.ask.body", { account: who, action: t(`oa.action.${action as "read"}`).toLowerCase(), what: e.path })}</p>
              );
            })()}
            <div className="flex flex-wrap gap-2">
              <Button onClick={() => setAsking(true)}>{t("ap.ask.button")}</Button>
              <Link to="/approvals" className="inline-flex h-10 items-center text-body text-primary underline underline-offset-2">{t("ap.ask.seeAll")}</Link>
            </div>
          </CardBody>
        </Card>
      ) : null}
      {asking ? <AskApprovalDialog explanation={e} action={action} onClose={() => setAsking(false)} /> : null}
      {proposing !== null ? <ProposeDialog objectId={id} explanation={e} index={proposing} action={action} onClose={() => setProposing(null)} /> : null}
    </div>
  );
}

function ProposeDialog({ objectId, explanation, index, action, onClose }: { objectId: string; explanation: Schemas["AccessExplanation"]; index: number; action: string; onClose: () => void }) {
  const nav = useNavigate();
  const fix = explanation.fixes[index];
  const [title, setTitle] = useState(t("ex.propose.defaultTitle", { who: explanation.principal.name, path: explanation.path }));
  const [reason, setReason] = useState("");
  const [canary, setCanary] = useState(fix.steps.length > 3 ? "1" : "0");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const submit = async () => {
    setBusy(true);
    setErr(null);
    try {
      const out = await api.post<Schemas["Change"]>("/api/v1/changes", {
        title: title.trim(),
        reason: reason.trim(),
        canary: Number(canary) || 0,
        goal: { action, object_id: objectId, principal_id: explanation.principal.id },
        grants: fix.steps.filter((s) => s.kind === "grant").map((s) => s.id),
        memberships: fix.steps.filter((s) => s.kind === "membership").map((s) => s.id),
      });
      nav(`/changes/${out.id}`);
    } catch (e) {
      setErr(e);
      setBusy(false);
    }
  };
  return (
    <Dialog open onClose={onClose} wide title={t("ex.propose.title")} footer={<><Button onClick={onClose}>{t("action.cancel")}</Button><Button variant="primary" loading={busy} disabled={!title.trim() || reason.trim().length < 3} onClick={submit}>{t("ex.propose.submit")}</Button></>}>
      <div className="grid gap-4">
        <p className="text-body text-muted-foreground">{t("ex.propose.intro")}</p>
        <ul className="list-disc pl-5 text-data">{fix.steps.map((s) => <li key={s.id}>{s.text}</li>)}</ul>
        <Field label={t("ex.propose.titleField")}>{(p) => <Input {...p} value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} />}</Field>
        <Field label={t("ex.propose.reason")} hint={t("ex.propose.reasonHint")}>{(p) => <Textarea {...p} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} />}</Field>
        <Field label={t("ex.propose.canary")} hint={t("ex.propose.canaryHint")} className="max-w-xs">{(p) => <Input {...p} type="number" min={0} max={50} value={canary} onChange={(e) => setCanary(e.target.value)} />}</Field>
        {err instanceof ApiError && err.status === 409 ? <Banner tone="caution">{t("ex.propose.refused")} {err.detail}</Banner> : <InlineError error={err} />}
      </div>
    </Dialog>
  );
}


