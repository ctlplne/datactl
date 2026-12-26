import { Link, useSearchParams } from "react-router-dom";
import { Plus } from "lucide-react";
import { useSession } from "@/auth/session";
import { LoadMore, StatusBadge, Time, DataTable, type Column } from "@/components/data";
import { EmptyState, NeedsRole, Denied } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { Badge, Button, Card, Field, Input, Select, linkButtonClass } from "@/components/ui";
import { type Page, type Schemas } from "@/lib/api";
import { useGet, useList } from "@/lib/query";
import { t } from "@/i18n";
import { CoverageChips, type Source } from "./shared";

const statuses = ["", "draft", "active", "paused", "retired"] as const;

export function healthOf(s: Source): { tone: "good" | "caution" | "bad" | "neutral"; label: string } {
  if (s.alert) return { tone: "bad", label: t(`sources.health.${s.alert.code}` as "sources.health.bad") };
  if (s.check_ok === true) return { tone: "good", label: t("sources.health.ok") };
  if (s.check_ok === false) return { tone: "caution", label: t("sources.health.bad") };
  return { tone: "neutral", label: t("sources.health.unchecked") };
}

export function Sources() {
  const { can } = useSession();
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const status = params.get("status") ?? "";
  const kind = params.get("kind") ?? "";
  const list = useList<Source>(can("sources.read") ? "/api/v1/sources" : null, { q, status, kind });
  const connectors = useGet<Page<Schemas["Descriptor"]>>(can("sources.read") ? "/api/v1/connectors" : null);
  if (!can("sources.read")) return <Denied permission="sources.read" />;
  const set = (k: string, v: string) => {
    const n = new URLSearchParams(params);
    if (v) n.set(k, v);
    else n.delete(k);
    setParams(n, { replace: true });
  };
  const filtered = !!(q || status || kind);
  const cols: Column<Source>[] = [
    {
      key: "name",
      header: t("sources.col.name"),
      sticky: true,
      cell: (s) => (
        <div className="min-w-40">
          <Link to={`/sources/${s.id}`} className="font-medium text-primary underline-offset-2 hover:underline">
            {s.name}
          </Link>
          <p className="text-caption text-muted-foreground">
            {s.kind} · {s.environment}
          </p>
        </div>
      ),
    },
    { key: "status", header: t("sources.col.status"), cell: (s) => <StatusBadge status={s.status} /> },
    {
      key: "health",
      header: t("sources.col.health"),
      hideBelow: "sm",
      cell: (s) => {
        const h = healthOf(s);
        return <Badge tone={h.tone}>{h.label}</Badge>;
      },
    },
    { key: "cov", header: t("sources.col.coverage"), cell: (s) => <CoverageChips counts={s.counts} /> },
    { key: "fresh", header: t("sources.col.fresh"), hideBelow: "md", cell: (s) => (s.content_at || s.discovered_at ? <Time value={s.content_at ?? s.discovered_at} relativeToo /> : <span className="text-muted-foreground">{t("sources.fresh.never")}</span>) },
  ];
  return (
    <div>
      <PageHeader
        title={t("sources.title")}
        intro={t("sources.intro")}
        actions={
          <>
            <Link to="/sources/sites" className={linkButtonClass("secondary")}>{t("sources.sites")}</Link>
            {can("sources.manage") ? (
              <Link to="/sources/new" className={linkButtonClass("primary")}>
                <Plus className="size-4" aria-hidden />
                {t("sources.add")}
              </Link>
            ) : null}
          </>
        }
      />
      {!can("sources.manage") ? (
        <div className="mb-4">
          <NeedsRole permission="sources.manage" />
        </div>
      ) : null}
      <Card>
        <form role="search" className="flex flex-wrap items-end gap-3 border-b border-border p-4" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("sources.search")} className="min-w-52 flex-1">
            {(p) => <Input {...p} type="search" value={q} onChange={(e) => set("q", e.target.value)} />}
          </Field>
          <Field label={t("sources.filter.status")}>
            {(p) => (
              <Select {...p} value={status} onChange={(e) => set("status", e.target.value)}>
                {statuses.map((s) => (
                  <option key={s} value={s}>
                    {s ? t(`status.${s}`) : t("filter.all")}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t("sources.filter.kind")}>
            {(p) => (
              <Select {...p} value={kind} onChange={(e) => set("kind", e.target.value)}>
                <option value="">{t("filter.all")}</option>
                {(connectors.data?.items ?? []).map((c) => (
                  <option key={c.kind} value={c.kind}>
                    {c.title}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          {filtered ? <Button variant="ghost" onClick={() => setParams({}, { replace: true })}>{t("action.clearFilters")}</Button> : null}
        </form>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(s) => s.id}
          caption={t("sources.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={
            filtered ? (
              <EmptyState title={t("sources.empty.filtered")} action={<Button onClick={() => setParams({}, { replace: true })}>{t("action.clearFilters")}</Button>} />
            ) : (
              <EmptyState
                title={t("sources.empty.title")}
                action={can("sources.manage") ? <Link to="/sources/new" className={linkButtonClass("primary")}>{t("sources.add")}</Link> : undefined}
              >
                {t("sources.empty.body")}
              </EmptyState>
            )
          }
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
    </div>
  );
}
