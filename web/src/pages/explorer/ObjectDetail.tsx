import { Link, useParams, useSearchParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { ObjectAccess } from "@/pages/access/ObjectAccess";
import { CasesAbout } from "@/pages/cases/CasesAbout";
import { ResponsiblePeople } from "@/pages/owners/ResponsiblePeople";
import { DataTable, DefinitionList, StatusBadge, TierBadge, Time, labelFor, type Column } from "@/components/data";
import { Banner, ErrorState, PageSkeleton } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { Badge, Card, CardBody, CardHeader, Mono } from "@/components/ui";
import { type Schemas } from "@/lib/api";
import { className, formatBytes, formatNumber, formatPercent } from "@/lib/format";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";

export function ObjectDetail() {
  const { id = "" } = useParams();
  const q = useGet<Schemas["ObjectDetail"]>(`/api/v1/objects/${id}`);
  const [params] = useSearchParams();
  const { can } = useSession();
  const tab = params.get("tab") === "access" && can("access.read") ? "access" : "details";
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const o = q.data;
  const unknown = ["denied", "encrypted", "unsupported", "unreadable", "masked", "not_inspected", "uninspectable"].includes(o.inspection);
  const cols: Column<Schemas["ObjectColumn"]>[] = [
    { key: "name", header: t("object.columns.name"), sticky: true, cell: (c) => <Mono>{c.name}</Mono> },
    { key: "type", header: t("object.columns.type"), cell: (c) => c.type },
    { key: "null", header: t("object.columns.nullable"), hideBelow: "md", cell: (c) => (c.nullable === undefined ? "" : c.nullable ? t("yes") : t("no")) },
    { key: "masked", header: t("object.columns.masked"), hideBelow: "md", cell: (c) => c.masked ?? "" },
    { key: "comment", header: t("object.columns.comment"), hideBelow: "lg", cell: (c) => c.comment ?? "" },
  ];
  return (
    <div className="grid gap-5">
      <PageHeader
        title={o.path}
        intro={`${o.kind} · ${o.source_name}`}
        crumbs={[{ to: "/explore?view=objects", label: t("explore.view.objects") }]}
        actions={
          <>
            <TierBadge tier={o.tier} />
            <StatusBadge status={o.inspection} prefix="inspection" />
          </>
        }
      />
      {can("access.read") ? (
        <nav aria-label={t("oa.nav")} className="border-b border-border">
          <ul className="flex gap-1">
            {(["details", "access"] as const).map((k) => (
              <li key={k}>
                <Link to={k === "access" ? "?tab=access" : "?"} aria-current={tab === k ? "page" : undefined} className={`-mb-px inline-flex h-10 items-center border-b-2 px-3 text-body font-medium ${tab === k ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}`}>
                  {t(`oa.tab.${k}`)}
                </Link>
              </li>
            ))}
          </ul>
        </nav>
      ) : null}
      {tab === "access" ? <ObjectAccess objectId={o.id} /> : null}
      <div hidden={tab === "access"} className="grid gap-5">
      {unknown ? (
        <Banner tone="caution" title={labelFor("inspection", o.inspection)}>
          <p>{o.state_note || labelFor("inspection.help", o.inspection)}</p>
          <p>{t("object.unknownNote")}</p>
        </Banner>
      ) : o.state_note ? (
        <Banner tone="info">{o.state_note}</Banner>
      ) : null}
      {o.reason === "masked_columns" ? <Banner tone="caution" title={t("uc.masked")}><p>{t("uc.maskedBody")}</p></Banner> : null}
      {o.removed_at ? <Banner tone="caution">{t("object.removedNote", { when: new Date(o.removed_at).toLocaleString() })}</Banner> : null}
      <Card>
        <CardHeader title={t("object.summary")} />
        <CardBody>
          <DefinitionList
            items={[
              { term: t("object.fact.source"), detail: <Link to={`/sources/${o.source_id}`} className="text-primary underline underline-offset-2">{o.source_name}</Link> },
              { term: t("object.fact.namespace"), detail: o.namespace },
              { term: t("object.fact.size"), detail: formatBytes(o.size_bytes) },
              ...(o.rows !== undefined ? [{ term: t("object.fact.rows"), detail: formatNumber(o.rows) }] : []),
              ...(o.parent ? [{ term: t("object.fact.parent"), detail: <Link to={`/explore/objects/${o.parent.id}`} className="text-primary underline underline-offset-2">{o.parent.path}</Link> }] : []),
              ...(o.children ? [{ term: t("object.fact.children"), detail: formatNumber(o.children) }] : []),
              { term: t("object.fact.owner"), detail: o.owner ? `${o.owner.name} (${t("objects.ownerVia", { via: o.owner.via })})` : t("objects.noOwner") },
              ...(o.provider_owner ? [{ term: t("object.fact.providerOwner"), detail: <Mono>{o.provider_owner}</Mono> }] : []),
              { term: t("object.fact.readers"), detail: formatNumber(o.direct_readers) },
              { term: t("object.fact.modified"), detail: <Time value={o.modified} /> },
              { term: t("object.fact.first"), detail: <Time value={o.first_seen} /> },
              { term: t("object.fact.last"), detail: <Time value={o.last_seen} /> },
              { term: t("object.fact.inspected"), detail: <Time value={o.inspected_at} /> },
            ]}
          />
        </CardBody>
      </Card>
      {can("activity.read") ? <p><Link to={`/activity?object_id=${o.id}`} className="text-primary underline underline-offset-2">{t("ac.link.object")}</Link></p> : null}
      <ResponsiblePeople type="object" id={o.id} name={o.path} />
      <CasesAbout refId={o.id} kind="object" />
      <Card>
        <CardHeader title={t("object.classes")} />
        <CardBody>
          {o.classes.length ? (
            <ul className="flex flex-wrap gap-2">
              {o.classes.map((c) => (
                <li key={c.class} className="rounded-control border border-border px-3 py-2 text-data">
                  <p className="font-medium">{className(c.class)}</p>
                  <p className="text-caption text-muted-foreground">
                    {t(`tier.${c.tier as "public"}`)} · {formatPercent(c.confidence)} · {t("findings.matches", { n: formatNumber(c.occurrences) })} · {labelFor("status", c.status)}
                  </p>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-data text-muted-foreground">{unknown ? t("object.unknownNote") : t("object.noFindings")}</p>
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("object.findings")} />
        <CardBody className="p-0">
          {o.findings.length ? (
            <ul>
              {o.findings.map((f) => (
                <li key={f.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-5 py-3 last:border-0">
                  <Link to={`/explore/findings/${f.id}`} className="font-medium text-primary underline-offset-2 hover:underline">
                    {className(f.class)}
                    {f.field ? ` · ${f.field}` : ""}
                  </Link>
                  <span className="flex items-center gap-2">
                    <TierBadge tier={f.tier} />
                    <StatusBadge status={f.status} />
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="p-5 text-data text-muted-foreground">{t("object.noFindings")}</p>
          )}
        </CardBody>
      </Card>
      {o.columns.length ? (
        <Card>
          <CardHeader title={t("object.columns")} />
          <DataTable rows={o.columns} columns={cols} rowKey={(c) => c.name} caption={t("object.columns")} />
        </Card>
      ) : null}
      {o.copies.length || o.similar.length ? (
        <div className="grid gap-5 md:grid-cols-2">
          {o.copies.length ? (
            <Card>
              <CardHeader title={t("object.copies")} description={t("object.copies.help")} />
              <CardBody>
                <ul className="grid gap-2">
                  {o.copies.map((c) => (
                    <li key={c.id}>
                      <Link to={`/explore/objects/${c.id}`} className="break-all text-primary underline underline-offset-2">{c.path}</Link> <span className="text-caption text-muted-foreground">{c.source_name}</span> <TierBadge tier={c.tier} />
                    </li>
                  ))}
                </ul>
              </CardBody>
            </Card>
          ) : null}
          {o.similar.length ? (
            <Card>
              <CardHeader title={t("object.similar")} description={t("object.similar.help")} />
              <CardBody>
                <ul className="grid gap-2">
                  {o.similar.map((c) => (
                    <li key={c.id}>
                      <Link to={`/explore/objects/${c.id}`} className="break-all text-primary underline underline-offset-2">{c.path}</Link> <Badge>{t("object.similarity", { n: Math.round(c.similarity * 100) })}</Badge>
                    </li>
                  ))}
                </ul>
              </CardBody>
            </Card>
          ) : null}
        </div>
      ) : null}
      {Object.keys(o.protection ?? {}).length || Object.keys(o.attributes ?? {}).length ? (
        <Card>
          <CardHeader title={t("object.protection")} />
          <CardBody>
            <DefinitionList items={[...Object.entries(o.protection ?? {}), ...Object.entries(o.attributes ?? {})].map(([k, v]) => ({ term: k, detail: v }))} />
          </CardBody>
        </Card>
      ) : null}
      </div>
    </div>
  );
}
