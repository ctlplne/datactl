import { Link } from "react-router-dom";
import { Plus } from "lucide-react";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, Time, type Column } from "@/components/data";
import { Denied, EmptyState, NeedsRole } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { Badge, Card, linkButtonClass } from "@/components/ui";
import { type Schemas } from "@/lib/api";
import { useList } from "@/lib/query";
import { t } from "@/i18n";

type Set = Schemas["PolicySet"];

export function Policies() {
  const { can } = useSession();
  const list = useList<Set>(can("policies.read") ? "/api/v1/policies" : null);
  if (!can("policies.read")) return <Denied permission="policies.read" />;
  const cols: Column<Set>[] = [
    {
      key: "name",
      header: t("policies.col.name"),
      sticky: true,
      cell: (p) => (
        <div className="min-w-44">
          <Link to={`/policies/${p.id}`} className="font-medium text-primary underline-offset-2 hover:underline">
            {p.name}
          </Link>
          {p.description ? <p className="text-caption text-muted-foreground">{p.description}</p> : null}
        </div>
      ),
    },
    { key: "latest", header: t("policies.col.latest"), cell: (p) => t("policies.revision", { n: p.latest_revision }) },
    { key: "approved", header: t("policies.col.approved"), hideBelow: "sm", cell: (p) => (p.approved_revision ? t("policies.revision", { n: p.approved_revision }) : <span className="text-muted-foreground">{t("policies.noneApproved")}</span>) },
    {
      key: "deployed",
      header: t("policies.col.deployed"),
      cell: (p) => (p.deployed_to.length ? <span className="flex flex-wrap gap-1">{p.deployed_to.map((g) => <Badge key={g} tone="good">{g}</Badge>)}</span> : <span className="text-muted-foreground">{t("policies.none")}</span>),
    },
    { key: "created", header: t("policies.col.created"), hideBelow: "lg", cell: (p) => <Time value={p.created_at} /> },
  ];
  return (
    <div>
      <PageHeader
        title={t("policies.title")}
        intro={t("policies.intro")}
        actions={
          can("policies.author") ? (
            <Link to="/policies/new" className={linkButtonClass("primary")}>
              <Plus className="size-4" aria-hidden />
              {t("policies.new")}
            </Link>
          ) : undefined
        }
      />
      {!can("policies.author") ? (
        <div className="mb-4">
          <NeedsRole permission="policies.author" />
        </div>
      ) : null}
      <Card>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(p) => p.id}
          caption={t("policies.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={
            <EmptyState
              title={t("policies.empty.title")}
              action={can("policies.author") ? <Link to="/policies/new" className={linkButtonClass("primary")}>{t("policies.new")}</Link> : undefined}
            >
              {t("policies.empty.body")}
            </EmptyState>
          }
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
      <section aria-labelledby="life" className="mt-6">
        <h2 id="life" className="mb-2 text-title font-semibold">{t("policies.lifecycle")}</h2>
        <ol className="grid gap-2 sm:grid-cols-5">
          {([1, 2, 3, 4, 5] as const).map((n) => (
            <li key={n} className="rounded-panel border border-border bg-card p-3 text-data">
              <span className="mb-1 grid size-6 place-items-center rounded-full border border-primary text-caption text-primary">{n}</span>
              {t(`policies.lifecycle.${n}`)}
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}
