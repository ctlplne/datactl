import { Link } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, Time, type Column } from "@/components/data";
import { useUrlFilters } from "@/components/filters";
import { Denied, EmptyState } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { Badge, Button, Card, Field, Select } from "@/components/ui";
import { type Page, type Schemas } from "@/lib/api";
import { useGet, useList } from "@/lib/query";
import { t, tn } from "@/i18n";

type Change = Schemas["Change"];
const stateList = ["planning", "proposed", "approved", "executing", "paused", "applied", "partial", "unverified", "failed", "verified", "reversed", "refused", "cancelled", "expired"] as const;

export function stateTone(s: string): "good" | "caution" | "bad" | "info" | "neutral" {
  return s === "verified" ? "good" : ["partial", "unverified", "failed", "paused"].includes(s) ? "bad" : ["proposed", "approved", "planning", "executing", "applied"].includes(s) ? "info" : "neutral";
}
export function ChangeState({ state }: { state: string }) {
  return <Badge tone={stateTone(state)}>{t(`chg.state.${state as "planning"}`)}</Badge>;
}

export function Changes() {
  const { can } = useSession();
  const f = useUrlFilters(["state", "source"] as const);
  const state = f.values.state || "open";
  const list = useList<Change>(can("changes.read") ? "/api/v1/changes" : null, { state: state === "all" ? "" : state, source: f.values.source }, { refetchInterval: 8000 });
  const sources = useGet<Page<Schemas["Source"]>>(can("sources.read") ? "/api/v1/sources" : null, { limit: 200 });
  if (!can("changes.read")) return <Denied permission="changes.read" />;
  const cols: Column<Change>[] = [
    {
      key: "title",
      header: t("chg.col.title"),
      sticky: true,
      cell: (c) => (
        <div className="min-w-48">
          <Link to={`/changes/${c.id}`} className="font-medium text-primary underline-offset-2 hover:underline">{c.title}</Link>
          <p className="text-caption text-muted-foreground">{t(`chg.kind.${c.kind}`)}</p>
        </div>
      ),
    },
    { key: "source", header: t("chg.col.source"), hideBelow: "md", cell: (c) => c.source_name },
    { key: "state", header: t("chg.col.state"), cell: (c) => <ChangeState state={c.state} /> },
    { key: "steps", header: t("chg.col.steps"), hideBelow: "sm", cell: (c) => t("chg.steps", { done: c.steps_done, n: c.steps }) },
    { key: "when", header: t("chg.col.proposed"), hideBelow: "lg", cell: (c) => <><Time value={c.proposed_at} relativeToo /> · {c.proposed_by}</> },
  ];
  return (
    <div>
      <PageHeader title={t("chg.title")} intro={t("chg.intro")} />
      <Card>
        <form role="search" className="flex flex-wrap items-end gap-3 border-b border-border p-4" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("chg.filter.state")}>
            {(p) => (
              <Select {...p} value={state} onChange={(e) => f.set({ state: e.target.value === "open" ? "" : e.target.value || "all" })}>
                <option value="open">{t("chg.filter.open")}</option>
                <option value="all">{t("chg.filter.all")}</option>
                {stateList.map((s) => <option key={s} value={s}>{t(`chg.state.${s}`)}</option>)}
              </Select>
            )}
          </Field>
          <Field label={t("chg.filter.source")}>
            {(p) => (
              <Select {...p} value={f.values.source} onChange={(e) => f.set({ source: e.target.value })}>
                <option value="">{t("filter.all")}</option>
                {(sources.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              </Select>
            )}
          </Field>
          {f.active ? <Button variant="ghost" size="sm" onClick={f.clear}>{t("action.clearFilters")}</Button> : null}
        </form>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(c) => c.id}
          caption={t("chg.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={<EmptyState title={t("chg.empty")}>{t("chg.emptyBody")}</EmptyState>}
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
      <span hidden>{tn("list.count", list.items.length)}</span>
    </div>
  );
}
