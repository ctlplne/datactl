import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, StatusBadge, Time, labelFor, type Column } from "@/components/data";
import { Denied, EmptyState, ErrorState, InlineError, PageSkeleton } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { Badge, Button, Card, CardBody, CardHeader, Field, Select, linkButtonClass } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";

type Revision = Schemas["PolicyRevision"];

export function PolicyDetail() {
  const { id = "" } = useParams();
  const { can, session } = useSession();
  const sets = useGet<Page<Schemas["PolicySet"]>>(can("policies.read") ? "/api/v1/policies" : null);
  const revs = useGet<Page<Revision>>(can("policies.read") ? `/api/v1/policies/${id}/revisions` : null);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [changes, setChanges] = useState<Schemas["PolicyChange"][] | null>(null);
  const [cmpErr, setCmpErr] = useState<unknown>(null);
  if (!can("policies.read")) return <Denied permission="policies.read" />;
  if (revs.isPending || sets.isPending) return <PageSkeleton />;
  if (revs.error) return <ErrorState error={revs.error} onRetry={() => revs.refetch()} />;
  const set = sets.data?.items.find((s) => s.id === id);
  const rows = [...revs.data.items].sort((a, b) => b.revision - a.revision);
  const name = set?.name ?? rows[0]?.title ?? id;
  const cols: Column<Revision>[] = [
    {
      key: "rev",
      header: t("pdetail.col.revision"),
      sticky: true,
      cell: (r) => (
        <Link to={`/policies/${id}/revisions/${r.revision}`} className="font-medium text-primary underline-offset-2 hover:underline">
          {t("policies.revision", { n: r.revision })}
        </Link>
      ),
    },
    { key: "status", header: t("pdetail.col.status"), cell: (r) => <StatusBadge status={r.status} /> },
    { key: "by", header: t("pdetail.col.by"), hideBelow: "md", cell: (r) => (r.created_by === session?.user.id ? t("pdetail.you") : r.created_by) },
    { key: "when", header: t("pdetail.col.when"), hideBelow: "sm", cell: (r) => <Time value={r.created_at} /> },
    { key: "note", header: t("pdetail.col.note"), hideBelow: "lg", cell: (r) => r.note },
  ];
  const run = async () => {
    setCmpErr(null);
    try {
      const out = await api.get<{ changes: Schemas["PolicyChange"][] }>(`/api/v1/policies/${id}/revisions/${to}/changes`, { with: from });
      setChanges(out.changes);
    } catch (e) {
      setCmpErr(e);
    }
  };
  return (
    <div className="grid gap-5">
      <PageHeader
        title={name}
        intro={set?.description}
        crumbs={[{ to: "/policies", label: t("pdetail.back") }]}
        actions={
          can("policies.author") ? (
            <Link to={`/policies/${id}/edit`} className={linkButtonClass("primary")}>
              {t("pdetail.edit")}
            </Link>
          ) : undefined
        }
      />
      <Card>
        <CardHeader title={t("pdetail.deployed")} />
        <CardBody>
          {set?.deployed_to.length ? (
            <ul className="flex flex-wrap gap-2">
              {set.deployed_to.map((g) => (
                <li key={g}>
                  <Link to="/gateway" className="no-underline">
                    <Badge tone="good">{g}</Badge>
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-body text-muted-foreground">{t("pdetail.deployedNone")}</p>
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("pdetail.revisions")} />
        <DataTable rows={rows} columns={cols} rowKey={(r) => String(r.revision)} caption={t("pdetail.revisions")} empty={<EmptyState title={t("pdetail.noRevisions")} />} />
      </Card>
      {rows.length > 1 ? (
        <Card>
          <CardHeader title={t("pdetail.compare")} description={t("pdetail.compare.help")} />
          <CardBody className="grid gap-4">
            <div className="flex flex-wrap items-end gap-3">
              <Field label={t("pdetail.compare.from")}>
                {(p) => (
                  <Select {...p} value={from} onChange={(e) => setFrom(e.target.value)}>
                    <option value="" />
                    {rows.map((r) => (
                      <option key={r.revision} value={r.revision}>
                        {t("policies.revision", { n: r.revision })}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
              <Field label={t("pdetail.compare.to")}>
                {(p) => (
                  <Select {...p} value={to} onChange={(e) => setTo(e.target.value)}>
                    <option value="" />
                    {rows.map((r) => (
                      <option key={r.revision} value={r.revision}>
                        {t("policies.revision", { n: r.revision })}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
              <Button onClick={run} disabled={!from || !to || from === to}>
                {t("pdetail.compare.run")}
              </Button>
            </div>
            <InlineError error={cmpErr} />
            {changes ? <ChangeList changes={changes} /> : null}
          </CardBody>
        </Card>
      ) : null}
    </div>
  );
}

export function ChangeList({ changes }: { changes: Schemas["PolicyChange"][] }) {
  if (!changes.length) return <p className="text-body text-muted-foreground">{t("pdetail.compare.none")}</p>;
  return (
    <ul className="grid gap-2">
      {changes.map((c, i) => (
        <li key={i} className="flex flex-wrap items-start gap-2 rounded-control border border-border px-3 py-2 text-data">
          <Badge tone={c.kind === "removed" ? "bad" : c.kind === "added" ? "good" : "caution"}>{labelFor("pdetail.change.kind", c.kind)}</Badge>
          <span className="min-w-0 flex-1">{c.text}</span>
        </li>
      ))}
    </ul>
  );
}
