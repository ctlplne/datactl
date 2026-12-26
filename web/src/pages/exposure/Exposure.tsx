import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, Route, Routes } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, labelFor, LoadMore, TierBadge, type Column } from "@/components/data";
import { useUrlFilters } from "@/components/filters";
import { Banner, Denied, EmptyState, ErrorState, NeedsRole } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { PageHeader, Tabs } from "@/components/page";
import { SealedName } from "@/components/SealedName";
import { useToast } from "@/components/toast";
import { Button, Card, CardBody, Field, Select } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { useGet, useList } from "@/lib/query";
import { t, tn } from "@/i18n";
import { Score, WhoChips } from "@/components/exposureBits";
import { ExposureDetail } from "./ExposureDetail";
import { Challenges } from "./Challenges";
import { Weights } from "./Weights";

type Item = Schemas["ExposureItem"];

export function Exposure() {
  const { can } = useSession();
  if (!can("access.read")) return <Denied permission="access.read" />;
  return (
    <Routes>
      <Route index element={<Area><Ranked /></Area>} />
      <Route path="challenges" element={<Area><Challenges /></Area>} />
      <Route path="weights" element={<Area><Weights /></Area>} />
      <Route path=":id" element={<ExposureDetail />} />
    </Routes>
  );
}

function Area({ children }: { children: React.ReactNode }) {
  return (
    <div>
      <PageHeader title={t("xp.title")} intro={t("xp.intro")} />
      <Tabs label={t("xp.nav")} items={[{ to: "/exposure", label: t("xp.tab.list"), end: true }, { to: "/exposure/challenges", label: t("xp.tab.challenges") }, { to: "/exposure/weights", label: t("xp.tab.weights") }]} />
      {children}
    </div>
  );
}

function NotCurrent() {
  const q = useGet<Page<Schemas["ExposureSourceStatus"]>>("/api/v1/exposure-status", undefined, { refetchInterval: 15_000 });
  const behind = (q.data?.items ?? []).filter((s) => s.problem || s.waiting);
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} compact />;
  if (!behind.length) return null;
  return (
    <Banner tone="caution" title={t("xp.notCurrent")}>
      <ul className="list-disc pl-5">{behind.map((s) => <li key={s.source_id}>{t("xp.notCurrentLine", { name: s.name, why: s.problem || t("xp.waiting") })}</li>)}</ul>
    </Banner>
  );
}

function Ranked() {
  const { can } = useSession();
  const toast = useToast();
  const qc = useQueryClient();
  const f = useUrlFilters(["source", "tier", "certain"] as const);
  const list = useList<Item>("/api/v1/exposure", { source: f.values.source, tier: f.values.tier, certain: f.values.certain }, { refetchInterval: 30_000 });
  const sources = useList<Schemas["Source"]>(can("sources.read") ? "/api/v1/sources" : null, { limit: 200 });
  const [chosen, setChosen] = useState<string[]>([]);
  const [opening, setOpening] = useState(false);
  const work = can("cases.work");
  const cols: Column<Item>[] = [
    ...(work
      ? [{ key: "pick", header: <span className="sr-only">{t("xp.case")}</span>, cell: (i: Item) => <input type="checkbox" className="size-4 accent-primary" aria-label={t("xp.col.select", { path: i.path })} disabled={chosen.length >= 20 && !chosen.includes(i.object_id)} checked={chosen.includes(i.object_id)} onChange={(e) => setChosen(e.target.checked ? [...chosen, i.object_id] : chosen.filter((x) => x !== i.object_id))} /> }]
      : []),
    { key: "object", header: t("xp.col.object"), sticky: !work, cell: (i) => <div className="min-w-40"><Link to={`/exposure/${i.object_id}`} className="font-medium text-primary underline-offset-2 hover:underline"><SealedName name={i.path} /></Link><p className="text-caption text-muted-foreground">{i.source_name} · {labelFor("objects.kind", i.kind)}</p></div> },
    { key: "rank", header: t("xp.col.rank"), cell: (i) => <Score item={i} /> },
    { key: "who", header: t("xp.col.who"), hideBelow: "sm", cell: (i) => <WhoChips item={i} /> },
    { key: "tier", header: t("xp.col.tier"), hideBelow: "md", cell: (i) => <TierBadge tier={i.tier} /> },
  ];
  const filtered = !!(f.values.source || f.values.tier || f.values.certain);
  return (
    <div className="grid gap-4">
      <NotCurrent />
      <Card>
        <form role="search" className="grid gap-3 border-b border-border p-4 sm:grid-cols-3" onSubmit={(e) => e.preventDefault()}>
          {can("sources.read") ? <div>
            <Field label={t("xp.filter.source")}>{(p) => <Select {...p} value={f.values.source} onChange={(e) => { setChosen([]); f.set({ source: e.target.value }); }}>
              <option value="">{t("filter.any")}</option>
              {f.values.source && !sources.items.some((s) => s.id === f.values.source) ? <option value={f.values.source}>{f.values.source}</option> : null}
              {sources.items.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </Select>}</Field>
            {sources.error ? <ErrorState error={sources.error} onRetry={() => sources.refetch()} compact /> : null}
            {sources.hasNextPage ? <LoadMore count={sources.items.length} hasNext loading={sources.isFetchingNextPage} onMore={() => sources.fetchNextPage()} /> : null}
          </div> : null}
          <Field label={t("xp.filter.tier")}>{(p) => <Select {...p} value={f.values.tier} onChange={(e) => { setChosen([]); f.set({ tier: e.target.value }); }}><option value="">{t("filter.any")}</option>{(["restricted", "confidential", "internal", "public"] as const).map((k) => <option key={k} value={k}>{t(`tier.${k}`)}</option>)}</Select>}</Field>
          <Field label={t("xp.filter.certain")}>{(p) => <Select {...p} value={f.values.certain} onChange={(e) => { setChosen([]); f.set({ certain: e.target.value }); }}><option value="">{t("filter.any")}</option><option value="true">{t("xp.filter.certain.true")}</option></Select>}</Field>
        </form>
        {chosen.length ? <CardBody className="flex flex-wrap items-center gap-3 border-b border-border"><Button variant="primary" onClick={() => setOpening(true)}>{tn("xp.openCases", chosen.length)}</Button></CardBody> : null}
        <DataTable rows={list.items} columns={cols} rowKey={(i) => i.object_id} caption={t("xp.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={filtered ? <EmptyState title={t("xp.emptyFiltered")} /> : <EmptyState title={t("xp.empty")}>{t("xp.emptyBody")}</EmptyState>} footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} />
      </Card>
      {!work ? <NeedsRole permission="cases.work" /> : null}
      {opening ? <OpenCases ids={chosen} onClose={() => setOpening(false)} onDone={async (m) => { toast(m); setOpening(false); setChosen([]); await qc.invalidateQueries({ queryKey: ["/api/v1/cases"] }); }} /> : null}
    </div>
  );
}

export function OpenCases({ ids, onClose, onDone }: { ids: string[]; onClose: () => void; onDone: (message: string) => Promise<void> }) {
  const [severity, setSeverity] = useState<Schemas["ExposureCasesInput"]["severity"]>("high");
  return (
    <FormDialog title={tn("xp.openCases", ids.length)} submitLabel={tn("xp.openCases", ids.length)} onClose={onClose} onSubmit={async () => {
      const out = await api.post<Schemas["OpenedCases"]>("/api/v1/exposure-cases", { object_ids: ids, severity });
      const items = out.items ?? [];
      await onDone(t("xp.opened", { opened: items.filter((x) => !x.existing).length, existing: items.filter((x) => x.existing).length }));
    }}>
      <p className="text-body text-muted-foreground">{t("xp.openCasesBody")}</p>
      <Field label={t("xp.severity")} className="max-w-xs">{(p) => <Select {...p} value={severity} onChange={(e) => setSeverity(e.target.value as typeof severity)}>{(["critical", "high", "medium", "low"] as const).map((s) => <option key={s} value={s}>{t(`severity.${s}`)}</option>)}</Select>}</Field>
    </FormDialog>
  );
}
