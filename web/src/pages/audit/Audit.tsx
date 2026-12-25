import { useState } from "react";
import { Route, Routes } from "react-router-dom";
import { CheckCircle2, XCircle } from "lucide-react";
import { useSession } from "@/auth/session";
import { DataTable, DefinitionList, LoadMore, StatusBadge, Time, type Column } from "@/components/data";
import { useUrlFilters } from "@/components/filters";
import { Banner, Denied, EmptyState, InlineError } from "@/components/feedback";
import { PageHeader, Tabs } from "@/components/page";
import { Badge, Button, Card, CardBody, CardHeader, Field, Input, Mono, ScrollRegion, Select } from "@/components/ui";
import { api, type Schemas } from "@/lib/api";
import { formatUtc } from "@/lib/format";
import { useList, useWrite } from "@/lib/query";
import { t, tn } from "@/i18n";

type Rec = Schemas["AuditRecord"];

export function Audit() {
  const { can } = useSession();
  if (!can("audit.read")) return <Denied permission="audit.read" />;
  return (
    <div>
      <PageHeader title={t("audit.title")} intro={t("audit.intro")} />
      <Tabs
        label={t("audit.nav")}
        items={[
          { to: "/audit", label: t("audit.tab.events"), end: true },
          { to: "/audit/verify", label: t("audit.tab.verify") },
          { to: "/audit/keys", label: t("audit.tab.keys") },
        ]}
      />
      <Routes>
        <Route index element={<Events />} />
        <Route path="verify" element={<Verify />} />
        <Route path="keys" element={<Keys />} />
      </Routes>
    </div>
  );
}

const keys = ["action", "actor", "target_type", "target_id", "outcome", "request_id", "from", "to"] as const;

function Events() {
  const f = useUrlFilters(keys);
  const toIso = (v: string) => (v ? new Date(v).toISOString() : "");
  const list = useList<Rec>("/api/v1/audit/events", { ...f.values, from: toIso(f.values.from), to: toIso(f.values.to) });
  const [open, setOpen] = useState<string | null>(null);
  const cols: Column<Rec>[] = [
    { key: "when", header: t("audit.col.when"), sticky: true, cell: (r) => <Time value={r.at} /> },
    { key: "who", header: t("audit.col.who"), cell: (r) => <Mono>{r.actor.id || r.actor.type}</Mono> },
    {
      key: "action",
      header: t("audit.col.action"),
      cell: (r) => (
        <div className="min-w-40">
          <button type="button" className="text-left font-mono text-data text-primary underline-offset-2 hover:underline" aria-expanded={open === r.id} onClick={() => setOpen(open === r.id ? null : r.id)}>
            {r.action}
          </button>
          {open === r.id ? <Detail r={r} /> : null}
        </div>
      ),
    },
    { key: "target", header: t("audit.col.target"), hideBelow: "md", cell: (r) => (r.target?.id || r.target?.type ? <Mono>{`${r.target.type ?? ""} ${r.target.id ?? ""}`.trim()}</Mono> : "") },
    { key: "out", header: t("audit.col.outcome"), cell: (r) => <StatusBadge status={r.outcome} prefix="outcome" /> },
    { key: "seq", header: t("audit.col.seq"), hideBelow: "lg", align: "right", cell: (r) => r.seq },
  ];
  return (
    <div className="grid gap-4">
      <Banner tone="info">{t("audit.noValues")}</Banner>
      <Card>
        <form role="search" className="grid gap-3 border-b border-border p-4 sm:grid-cols-2 lg:grid-cols-4" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("audit.filter.action")}>{(p) => <Input {...p} value={f.values.action} onChange={(e) => f.set({ action: e.target.value })} placeholder="policy.deploy" />}</Field>
          <Field label={t("audit.filter.actor")}>{(p) => <Input {...p} value={f.values.actor} onChange={(e) => f.set({ actor: e.target.value })} placeholder="usr_…" />}</Field>
          <Field label={t("audit.filter.targetType")}>{(p) => <Input {...p} value={f.values.target_type} onChange={(e) => f.set({ target_type: e.target.value })} placeholder="source" />}</Field>
          <Field label={t("audit.filter.targetId")}>{(p) => <Input {...p} value={f.values.target_id} onChange={(e) => f.set({ target_id: e.target.value })} />}</Field>
          <Field label={t("audit.filter.outcome")}>
            {(p) => (
              <Select {...p} value={f.values.outcome} onChange={(e) => f.set({ outcome: e.target.value })}>
                <option value="">{t("filter.any")}</option>
                {(["success", "denied", "failed", "pending"] as const).map((o) => <option key={o} value={o}>{t(`outcome.${o}`)}</option>)}
              </Select>
            )}
          </Field>
          <Field label={t("audit.filter.request")}>{(p) => <Input {...p} value={f.values.request_id} onChange={(e) => f.set({ request_id: e.target.value })} placeholder="req_…" />}</Field>
          <Field label={t("audit.filter.from")}>{(p) => <Input {...p} type="datetime-local" value={f.values.from} onChange={(e) => f.set({ from: e.target.value })} />}</Field>
          <Field label={t("audit.filter.to")}>{(p) => <Input {...p} type="datetime-local" value={f.values.to} onChange={(e) => f.set({ to: e.target.value })} />}</Field>
          {f.active ? <div className="sm:col-span-2 lg:col-span-4"><Button size="sm" variant="ghost" onClick={f.clear}>{t("action.clearFilters")}</Button></div> : null}
        </form>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(r) => r.id}
          caption={t("audit.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={<EmptyState title={t("audit.empty")}>{t("audit.empty.body")}</EmptyState>}
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
    </div>
  );
}

function Detail({ r }: { r: Rec }) {
  const data = r.detail && typeof r.detail === "object" && Object.keys(r.detail as object).length ? JSON.stringify(r.detail, null, 2) : "";
  return (
    <div className="mt-2 max-w-xl rounded-control bg-muted/60 p-3 text-data">
      <DefinitionList
        items={[
          { term: t("audit.detail.utc"), detail: formatUtc(r.at) },
          ...(r.on_behalf_of ? [{ term: t("audit.detail.onBehalf"), detail: <Mono>{r.on_behalf_of}</Mono> }] : []),
          ...(r.reason ? [{ term: t("audit.detail.reason"), detail: r.reason }] : []),
          ...(r.request_id ? [{ term: t("audit.detail.request"), detail: <Mono>{r.request_id}</Mono> }] : []),
          { term: t("audit.detail.hash"), detail: <Mono>{r.hash}</Mono> },
        ]}
      />
      {data ? (
        <div className="mt-2">
          <p className="font-medium">{t("audit.detail.data")}</p>
          <ScrollRegion as="pre" label={t("audit.detail.data")} className="mt-1 max-h-60 overflow-auto font-mono text-caption">{data}</ScrollRegion>
        </div>
      ) : null}
    </div>
  );
}

function Verify() {
  const m = useWrite<void, Schemas["AuditChainCheck"]>(() => api.get<Schemas["AuditChainCheck"]>("/api/v1/audit/verify"), []);
  const r = m.data;
  return (
    <Card>
      <CardHeader title={t("verify.title")} description={t("verify.intro")} />
      <CardBody className="grid gap-4">
        <div>
          <Button variant="primary" onClick={() => m.mutate()} loading={m.isPending}>
            {m.isPending ? t("verify.running") : t("verify.run")}
          </Button>
        </div>
        <InlineError error={m.error} />
        {r ? (
          <div aria-live="polite" className="grid gap-3">
            <Banner tone={r.intact ? "good" : "bad"} title={r.intact ? t("verify.intact") : t("verify.broken")}>
              <p className="flex items-start gap-2">
                {r.intact ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden /> : <XCircle className="mt-0.5 size-4 shrink-0 text-destructive" aria-hidden />}
                {t(r.intact ? "verify.intact.body" : "verify.broken.body", { n: tn("list.count", r.checked) })}
              </p>
            </Banner>
            {r.problems.length ? (
              <div>
                <h3 className="text-data font-semibold">{t("verify.problems")}</h3>
                <ul className="mt-1 list-disc pl-5 text-data">{r.problems.map((p, i) => <li key={i}>{t("verify.problem", { seq: p.seq, reason: p.reason })}</li>)}</ul>
              </div>
            ) : null}
            <div>
              <h3 className="text-data font-semibold">{t("verify.limits")}</h3>
              <p className="text-data text-muted-foreground">{r.limits}</p>
              <p className="mt-1 text-data text-muted-foreground">{t("verify.external")}</p>
            </div>
          </div>
        ) : null}
      </CardBody>
    </Card>
  );
}

function Keys() {
  const list = useList<Schemas["PublicKey"]>("/api/v1/audit/keys");
  const cols: Column<Schemas["PublicKey"]>[] = [
    { key: "id", header: t("keys.col.id"), sticky: true, cell: (k) => <Mono>{k.id}</Mono> },
    { key: "purpose", header: t("keys.col.purpose"), cell: (k) => k.purpose },
    { key: "created", header: t("keys.col.created"), hideBelow: "sm", cell: (k) => <Time value={k.created_at} /> },
    { key: "state", header: t("keys.col.state"), cell: (k) => (k.revoked_at ? <Badge tone="bad">{t("keys.state.revoked")}</Badge> : k.retired_at ? <Badge>{t("keys.state.retired")}</Badge> : <Badge tone="good">{t("keys.state.active")}</Badge>) },
    { key: "pub", header: t("keys.public"), hideBelow: "md", cell: (k) => <Mono className="text-caption">{k.public_key}</Mono> },
  ];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("keys.intro")}</p>
      <Card><DataTable rows={list.items} columns={cols} rowKey={(k) => k.id} caption={t("keys.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("keys.empty")} />} /></Card>
    </div>
  );
}
