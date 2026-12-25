import { Link } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, StatusBadge, TierBadge, Time, type Column } from "@/components/data";
import { useUrlFilters } from "@/components/filters";
import { Denied, EmptyState } from "@/components/feedback";
import { Badge, Button, Card, Field, Input, Select } from "@/components/ui";
import { type Schemas } from "@/lib/api";
import { useList } from "@/lib/query";
import { className } from "@/lib/format";
import { t } from "@/i18n";

type Dec = Schemas["DecisionSummary"];
const keys = ["outcome", "subject", "destination", "class", "channel", "from", "to"] as const;
const outcomes = ["allow", "allow_with_obligations", "deny", "hold", "quarantine", "require_justification"] as const;

export function Decisions() {
  const { can } = useSession();
  const f = useUrlFilters(keys);
  const toIso = (v: string) => (v ? new Date(v).toISOString() : "");
  const list = useList<Dec>(can("decisions.read") ? "/api/v1/decisions" : null, { ...f.values, from: toIso(f.values.from), to: toIso(f.values.to) });
  if (!can("decisions.read")) return <Denied permission="decisions.read" />;
  const cols: Column<Dec>[] = [
    {
      key: "when",
      header: t("dec.col.when"),
      sticky: true,
      cell: (d) => (
        <Link to={`/gateway/decisions/${d.id}`} className="font-medium text-primary underline-offset-2 hover:underline">
          <Time value={d.at} />
        </Link>
      ),
    },
    {
      key: "who",
      header: t("dec.col.who"),
      cell: (d) => (
        <div className="min-w-32">
          <p>{d.subject_name || d.subject_id}</p>
          {d.on_behalf_of ? <p className="text-caption text-muted-foreground">{t("dec.onBehalf", { name: d.on_behalf_of })}</p> : null}
        </div>
      ),
    },
    { key: "action", header: t("dec.col.action"), hideBelow: "sm", cell: (d) => <span className="font-mono text-data">{d.action}</span> },
    { key: "dest", header: t("dec.col.destination"), hideBelow: "md", cell: (d) => d.destination },
    {
      key: "outcome",
      header: t("dec.col.outcome"),
      cell: (d) => (
        <div>
          <StatusBadge status={d.outcome} prefix="outcome" />
          {d.mode === "observe" || d.observed.length ? <p className="mt-1 text-caption text-muted-foreground">{d.mode === "observe" ? t("dec.observedOnly") : ""}</p> : null}
        </div>
      ),
    },
    {
      key: "classes",
      header: t("dec.col.classes"),
      hideBelow: "lg",
      cell: (d) => (
        <div className="flex flex-wrap items-center gap-1">
          {d.tier ? <TierBadge tier={d.tier} /> : null}
          {d.classes.slice(0, 3).map((c) => <Badge key={c}>{className(c)}</Badge>)}
        </div>
      ),
    },
    { key: "mode", header: t("dec.col.mode"), hideBelow: "lg", cell: (d) => t(`mode.${d.mode as "enforce"}`) },
  ];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("dec.intro")}</p>
      <Card>
        <form role="search" className="grid gap-3 border-b border-border p-4 sm:grid-cols-2 lg:grid-cols-4" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("dec.filter.outcome")}>
            {(p) => (
              <Select {...p} value={f.values.outcome} onChange={(e) => f.set({ outcome: e.target.value })}>
                <option value="">{t("filter.any")}</option>
                {outcomes.map((o) => <option key={o} value={o}>{t(`outcome.${o}`)}</option>)}
              </Select>
            )}
          </Field>
          <Field label={t("dec.filter.subject")}>{(p) => <Input {...p} value={f.values.subject} onChange={(e) => f.set({ subject: e.target.value })} placeholder="svc_…" />}</Field>
          <Field label={t("dec.filter.destination")}>{(p) => <Input {...p} value={f.values.destination} onChange={(e) => f.set({ destination: e.target.value })} placeholder="dst_…" />}</Field>
          <Field label={t("dec.filter.class")}>{(p) => <Input {...p} value={f.values.class} onChange={(e) => f.set({ class: e.target.value })} placeholder="personal.email" />}</Field>
          <Field label={t("dec.filter.channel")}>{(p) => <Input {...p} value={f.values.channel} onChange={(e) => f.set({ channel: e.target.value })} placeholder="gateway.model" />}</Field>
          <Field label={t("dec.filter.from")}>{(p) => <Input {...p} type="datetime-local" value={f.values.from} onChange={(e) => f.set({ from: e.target.value })} />}</Field>
          <Field label={t("dec.filter.to")}>{(p) => <Input {...p} type="datetime-local" value={f.values.to} onChange={(e) => f.set({ to: e.target.value })} />}</Field>
          {f.active ? <div className="flex items-end"><Button variant="ghost" size="sm" onClick={f.clear}>{t("action.clearFilters")}</Button></div> : null}
        </form>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(d) => d.id}
          caption={t("dec.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={<EmptyState title={t("dec.empty.title")}>{t("dec.empty.body")}</EmptyState>}
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
    </div>
  );
}
