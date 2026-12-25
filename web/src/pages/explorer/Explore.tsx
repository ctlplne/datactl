import { Link } from "react-router-dom";
import { Info } from "lucide-react";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, StatusBadge, TierBadge, Time, labelFor, type Column } from "@/components/data";
import { useUrlFilters } from "@/components/filters";
import { Banner, Denied, EmptyState } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { Badge, Button, Card, Checkbox, Field, Input, Select } from "@/components/ui";
import { type Page, type Schemas } from "@/lib/api";
import { className, formatNumber, formatPercent } from "@/lib/format";
import { useGet, useList } from "@/lib/query";
import { t } from "@/i18n";

type Finding = Schemas["Finding"];
type Obj = Schemas["Object"];
const findingKeys = ["source", "class", "tier", "status", "min_confidence", "object"] as const;
const objectKeys = ["source", "class", "tier", "kind", "inspection", "unowned", "stale", "removed", "q", "parent"] as const;

export function confidenceLabel(c: number): string {
  return c >= 0.85 ? t("findings.confidence.high") : c >= 0.6 ? t("findings.confidence.medium") : t("findings.confidence.low");
}

export function Explore() {
  const { can } = useSession();
  const { params, set } = useUrlFilters(["view"]);
  const rawView = params.get("view");
  // Links from Home carry object filters only; they land on the objects view.
  const objectish = ["unowned", "inspection", "stale", "removed", "kind", "q"].some((k) => params.get(k));
  const view = rawView === "objects" || rawView === "findings" ? rawView : objectish ? "objects" : "findings";
  if (!can("inventory.read")) return <Denied permission="inventory.read" />;
  return (
    <div>
      <PageHeader title={t("explore.title")} intro={t("explore.intro")} />
      <div className="mb-5">
        <Banner tone="info">{t("explore.noValues")}</Banner>
      </div>
      <div role="group" aria-label={t("explore.view")} className="mb-4 flex gap-1 border-b border-border">
        {(["findings", "objects"] as const).map((v) => (
          <button
            key={v}
            type="button"
            aria-pressed={view === v}
            onClick={() => set({ view: v })}
            className={`-mb-px h-10 border-b-2 px-3 text-body font-medium ${view === v ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}`}
          >
            {t(`explore.view.${v}`)}
          </button>
        ))}
      </div>
      {view === "findings" ? <Findings /> : <Objects />}
    </div>
  );
}

function SourceSelect({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const sources = useGet<Page<Schemas["Source"]>>("/api/v1/sources", { limit: 200 });
  return (
    <Field label={t("explore.filter.source")}>
      {(p) => (
        <Select {...p} value={value} onChange={(e) => onChange(e.target.value)}>
          <option value="">{t("filter.all")}</option>
          {(sources.data?.items ?? []).map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
        </Select>
      )}
    </Field>
  );
}

function ClassSelect({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const classes = useGet<Page<Schemas["Class"]>>("/api/v1/classes");
  return (
    <Field label={t("explore.filter.class")}>
      {(p) => (
        <Select {...p} value={value} onChange={(e) => onChange(e.target.value)}>
          <option value="">{t("filter.any")}</option>
          {value && !classes.data?.items.some((c) => c.id === value) ? <option value={value}>{value}</option> : null}
          {(classes.data?.items ?? []).map((c) => (
            <option key={c.id} value={c.id}>
              {c.name} ({c.id})
            </option>
          ))}
        </Select>
      )}
    </Field>
  );
}

function Findings() {
  const f = useUrlFilters(findingKeys);
  const list = useList<Finding>("/api/v1/findings", { ...f.values });
  const cols: Column<Finding>[] = [
    {
      key: "class",
      header: t("findings.col.class"),
      sticky: true,
      cell: (x) => (
        <div className="min-w-44">
          <Link to={`/explore/findings/${x.id}`} className="font-medium text-primary underline-offset-2 hover:underline">
            {className(x.class)}
          </Link>
          <div className="mt-1">
            <TierBadge tier={x.tier} />
          </div>
        </div>
      ),
    },
    {
      key: "where",
      header: t("findings.col.where"),
      cell: (x) => (
        <div className="min-w-40">
          <Link to={`/explore/objects/${x.object_id}`} className="break-all underline-offset-2 hover:underline">
            {x.object_path}
          </Link>
          <p className="text-caption text-muted-foreground">
            {x.field ? `${t("findings.field", { field: x.field })} · ` : ""}
            {x.source_name}
          </p>
        </div>
      ),
    },
    { key: "conf", header: t("findings.col.confidence"), hideBelow: "sm", cell: (x) => `${formatPercent(x.confidence)} · ${confidenceLabel(x.confidence)}` },
    { key: "n", header: t("findings.col.count"), hideBelow: "md", align: "right", cell: (x) => formatNumber(x.occurrences) },
    { key: "status", header: t("findings.col.status"), cell: (x) => <StatusBadge status={x.status} /> },
    { key: "seen", header: t("findings.col.seen"), hideBelow: "lg", cell: (x) => <Time value={x.last_seen} relativeToo /> },
  ];
  return (
    <Card>
      <form role="search" aria-label={t("explore.filters")} className="grid gap-3 border-b border-border p-4 sm:grid-cols-2 lg:grid-cols-5" onSubmit={(e) => e.preventDefault()}>
        <SourceSelect value={f.values.source} onChange={(v) => f.set({ source: v })} />
        <ClassSelect value={f.values.class} onChange={(v) => f.set({ class: v })} />
        <Field label={t("explore.filter.tier")}>
          {(p) => (
            <Select {...p} value={f.values.tier} onChange={(e) => f.set({ tier: e.target.value })}>
              <option value="">{t("filter.any")}</option>
              {(["restricted", "confidential", "internal", "public"] as const).map((x) => (
                <option key={x} value={x}>
                  {t(`tier.${x}`)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("explore.filter.status")}>
          {(p) => (
            <Select {...p} value={f.values.status} onChange={(e) => f.set({ status: e.target.value })}>
              <option value="">{t("filter.any")}</option>
              {(["open", "confirmed", "dismissed", "corrected", "resolved"] as const).map((x) => (
                <option key={x} value={x}>
                  {t(`status.${x}`)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("explore.filter.confidence")}>
          {(p) => (
            <Select {...p} value={f.values.min_confidence} onChange={(e) => f.set({ min_confidence: e.target.value })}>
              <option value="">{t("filter.any")}</option>
              {(["0.5", "0.8", "0.95"] as const).map((x) => (
                <option key={x} value={x}>
                  {t(`explore.filter.confidence.${x}`)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        {f.active ? (
          <div className="sm:col-span-2 lg:col-span-5">
            <Button variant="ghost" size="sm" onClick={f.clear}>
              {t("action.clearFilters")}
            </Button>
          </div>
        ) : null}
      </form>
      <DataTable
        rows={list.items}
        columns={cols}
        rowKey={(x) => x.id}
        caption={t("findings.table")}
        loading={list.isPending}
        error={list.error}
        onRetry={() => list.refetch()}
        empty={
          <EmptyState title={t("findings.empty")} icon={<Info className="size-6" />} action={f.active ? <Button onClick={f.clear}>{t("action.clearFilters")}</Button> : undefined}>
            {t("findings.emptyBody")}
          </EmptyState>
        }
        footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
      />
    </Card>
  );
}

function Objects() {
  const f = useUrlFilters(objectKeys);
  const list = useList<Obj>("/api/v1/objects", { ...f.values });
  const inspections = ["complete", "sampled", "partial", "masked", "denied", "encrypted", "unsupported", "not_inspected"];
  const cols: Column<Obj>[] = [
    {
      key: "name",
      header: t("objects.col.name"),
      sticky: true,
      cell: (o) => (
        <div className="min-w-44">
          <Link to={`/explore/objects/${o.id}`} className="font-medium break-all text-primary underline-offset-2 hover:underline">
            {o.path}
          </Link>
          <p className="text-caption text-muted-foreground">
            {o.kind}
            {o.rows !== undefined ? ` · ${t("objects.sizeRows", { n: formatNumber(o.rows) })}` : ""}
          </p>
          {o.classes.length ? (
            <div className="mt-1 flex flex-wrap gap-1">
              {o.classes.slice(0, 3).map((c) => (
                <Badge key={c.class}>{className(c.class)}</Badge>
              ))}
              {o.classes.length > 3 ? <Badge>+{o.classes.length - 3}</Badge> : null}
            </div>
          ) : null}
        </div>
      ),
    },
    { key: "src", header: t("objects.col.source"), hideBelow: "md", cell: (o) => o.source_name },
    { key: "tier", header: t("objects.col.tier"), cell: (o) => <TierBadge tier={o.tier} /> },
    {
      key: "read",
      header: t("objects.col.read"),
      cell: (o) => (
        <div className="max-w-56">
          <StatusBadge status={o.inspection} prefix="inspection" />
          {o.stale ? <Badge tone="caution" className="ml-1">{t("objects.stale")}</Badge> : null}
          {o.state_note ? <p className="mt-1 text-caption text-muted-foreground">{o.state_note}</p> : null}
        </div>
      ),
    },
    { key: "owner", header: t("objects.col.owner"), hideBelow: "lg", cell: (o) => (o.owner ? o.owner.name : <span className="text-muted-foreground">{t("objects.noOwner")}</span>) },
    { key: "seen", header: t("objects.col.seen"), hideBelow: "lg", cell: (o) => <Time value={o.last_seen} relativeToo /> },
  ];
  return (
    <Card>
      <form role="search" aria-label={t("explore.filters")} className="grid gap-3 border-b border-border p-4 sm:grid-cols-2 lg:grid-cols-4" onSubmit={(e) => e.preventDefault()}>
        <Field label={t("explore.filter.search")} className="sm:col-span-2 lg:col-span-1">
          {(p) => <Input {...p} type="search" value={f.values.q} onChange={(e) => f.set({ q: e.target.value })} />}
        </Field>
        <SourceSelect value={f.values.source} onChange={(v) => f.set({ source: v })} />
        <ClassSelect value={f.values.class} onChange={(v) => f.set({ class: v })} />
        <Field label={t("explore.filter.tier")}>
          {(p) => (
            <Select {...p} value={f.values.tier} onChange={(e) => f.set({ tier: e.target.value })}>
              <option value="">{t("filter.any")}</option>
              <option value="sensitive">{t("tier.sensitive")}</option>
              {(["restricted", "confidential", "internal", "public"] as const).map((x) => (
                <option key={x} value={x}>
                  {t(`tier.${x}`)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("explore.filter.inspection")}>
          {(p) => (
            <Select {...p} value={f.values.inspection} onChange={(e) => f.set({ inspection: e.target.value })}>
              <option value="">{t("filter.any")}</option>
              {inspections.map((x) => (
                <option key={x} value={x}>
                  {labelFor("inspection", x)}
                </option>
              ))}
              {f.values.inspection && !inspections.includes(f.values.inspection) ? <option value={f.values.inspection}>{labelFor("inspection", f.values.inspection)}</option> : null}
            </Select>
          )}
        </Field>
        <Field label={t("explore.filter.kind")}>{(p) => <Input {...p} value={f.values.kind} onChange={(e) => f.set({ kind: e.target.value })} />}</Field>
        <div className="flex flex-wrap items-end gap-x-5 gap-y-2 sm:col-span-2 lg:col-span-1">
          <Checkbox label={t("explore.filter.unowned")} checked={f.values.unowned === "true"} onChange={(e) => f.set({ unowned: e.target.checked ? "true" : "" })} />
          <Checkbox label={t("explore.filter.stale")} checked={f.values.stale === "true"} onChange={(e) => f.set({ stale: e.target.checked ? "true" : "" })} />
          <Checkbox label={t("explore.filter.removed")} checked={f.values.removed === "true"} onChange={(e) => f.set({ removed: e.target.checked ? "true" : "" })} />
        </div>
        {f.active ? (
          <div className="sm:col-span-2 lg:col-span-4">
            <Button variant="ghost" size="sm" onClick={f.clear}>
              {t("action.clearFilters")}
            </Button>
          </div>
        ) : null}
      </form>
      <DataTable
        rows={list.items}
        columns={cols}
        rowKey={(o) => o.id}
        caption={t("objects.table")}
        loading={list.isPending}
        error={list.error}
        onRetry={() => list.refetch()}
        empty={
          <EmptyState title={t("objects.empty")} action={f.active ? <Button onClick={f.clear}>{t("action.clearFilters")}</Button> : undefined}>
            {t("objects.emptyBody")}
          </EmptyState>
        }
        footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
      />
    </Card>
  );
}


