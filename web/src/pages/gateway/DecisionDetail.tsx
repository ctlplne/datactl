import { Link, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DefinitionList, StatusBadge, TierBadge, Time, DataTable, labelFor, type Column } from "@/components/data";
import { Banner, Denied, ErrorState, PageSkeleton } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { Badge, Card, CardBody, CardHeader, Mono } from "@/components/ui";
import { type Schemas } from "@/lib/api";
import { className, formatBytes, formatNumber } from "@/lib/format";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";

function obligationText(o: Schemas["DecisionObligation"]): string {
  const key = `decd.obligation.${o.type}`;
  const base = labelFor("decd.obligation", o.type);
  if (o.type === "minimize") return t("decd.obligation.minimize", { fields: (o.allow_fields ?? []).join(", ") || t("none").toLowerCase() });
  if (o.type === "redact") return t("decd.obligation.redact", { classes: (o.classes ?? []).join(", ") }) + (o.strategy ? ` (${o.strategy})` : "");
  if (o.type === "tokenize") return t("decd.obligation.tokenize", { classes: (o.classes ?? []).join(", ") });
  return key && base;
}

export function DecisionDetail() {
  const { id = "" } = useParams();
  const { can } = useSession();
  const q = useGet<Schemas["DecisionSummary"]>(can("decisions.read") ? `/api/v1/decisions/${id}` : null);
  if (!can("decisions.read")) return <Denied permission="decisions.read" />;
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;
  const rec = d.record as Schemas["GatewayRecord"] | undefined;
  const req = rec?.request;
  const dec = rec?.decision;
  const rel = rec?.release;
  const testCols: Column<Schemas["FactTest"]>[] = [
    { key: "fact", header: t("decd.decided.testFact"), sticky: true, cell: (x) => <Mono>{x.fact}</Mono> },
    { key: "op", header: "", hideBelow: "sm", cell: (x) => t(`op.${x.op}` as "op.eq") },
    { key: "exp", header: t("decd.decided.testExpected"), cell: (x) => <span className="break-all">{x.expected}</span> },
    { key: "act", header: t("decd.decided.testActual"), cell: (x) => <span className="break-all">{x.actual}</span> },
    { key: "res", header: t("decd.decided.testResult"), cell: (x) => <Badge tone={x.result === "true" ? "good" : x.result === "false" ? "neutral" : "caution"}>{x.result}</Badge> },
    { key: "why", header: t("decd.decided.testWhy"), hideBelow: "lg", cell: (x) => x.why ?? "" },
  ];
  return (
    <div className="grid gap-5">
      <PageHeader
        title={t("decd.title")}
        intro={`${d.action} · ${d.destination}`}
        crumbs={[{ to: "/gateway/decisions", label: t("decd.back") }]}
        actions={
          <>
            <StatusBadge status={d.outcome} prefix="outcome" />
            <Badge>{t(`mode.${d.mode as "enforce"}`)}</Badge>
          </>
        }
      />
      {d.mode === "observe" ? <Banner tone="info">{t("dec.observedOnly")}. {t("mode.help.observe")}</Banner> : null}
      <Card>
        <CardHeader title={t("decd.asked")} />
        <CardBody>
          <DefinitionList
            items={[
              { term: t("decd.asked.who"), detail: `${d.subject_name || d.subject_id}${req?.subject?.kind ? ` (${req.subject.kind})` : ""}` },
              ...(d.on_behalf_of ? [{ term: t("decd.asked.onBehalf"), detail: d.on_behalf_of }] : []),
              { term: t("decd.asked.action"), detail: <Mono>{d.action}</Mono> },
              { term: t("decd.asked.channel"), detail: d.channel },
              ...(d.purpose ? [{ term: t("decd.asked.purpose"), detail: d.purpose }] : []),
              { term: t("decd.asked.destination"), detail: `${d.destination}${req?.destination?.trust ? ` (${req.destination.trust}, ${req.destination.locality ?? ""})` : ""}` },
              { term: t("decd.asked.gateway"), detail: d.gateway },
              { term: t("decd.asked.tier"), detail: <TierBadge tier={d.tier} /> },
              { term: t("decd.asked.classes"), detail: d.classes.length ? <span className="flex flex-wrap gap-1">{d.classes.map((c) => <Badge key={c}>{className(c)}</Badge>)}</span> : t("none") },
              ...(req?.content ? [{ term: t("decd.asked.content"), detail: t("decd.asked.contentNote", { bytes: formatNumber(req.content.bytes), state: labelFor("inspection", req.content.inspection) }) }] : []),
              ...(req?.resources?.length ? [{ term: t("decd.asked.resources"), detail: req.resources.map((r) => `${r.kind} ${r.ref}`).join(", ") }] : []),
              ...(req?.delegation ? [{ term: t("decd.asked.delegation"), detail: `${req.delegation.grant_id} (${req.delegation.status})` }] : []),
            ]}
          />
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("decd.decided")} />
        <CardBody className="grid gap-4">
          <DefinitionList
            items={[
              { term: t("decd.decided.outcome"), detail: <StatusBadge status={d.outcome} prefix="outcome" /> },
              { term: t("decd.decided.rule"), detail: d.rule_id ? <Mono>{d.rule_id}</Mono> : t("none") },
              { term: t("decd.decided.code"), detail: <Mono>{d.code}</Mono> },
              ...(dec?.policy ? [{ term: t("decd.decided.policy"), detail: <>{dec.policy.set} · {t("policies.revision", { n: dec.policy.revision })}</> }] : []),
              { term: t("decd.decided.at"), detail: <Time value={d.at} /> },
            ]}
          />
          {dec?.reasons?.length ? (
            <div className="grid gap-3">
              <h3 className="text-data font-semibold">{t("decd.decided.reasons")}</h3>
              {dec.reasons.map((r, i) => (
                <div key={i} className="rounded-control border border-border p-3">
                  <p className="text-body font-medium">{r.message}</p>
                  <p className="font-mono text-caption text-muted-foreground">{r.code}{r.rule_id ? ` · ${r.rule_id}` : ""}</p>
                  {r.tests?.length ? (
                    <div className="mt-2">
                      <p className="text-data font-medium">{t("decd.decided.tests")}</p>
                      <DataTable rows={r.tests} columns={testCols} rowKey={(x) => `${x.fact}${x.op}${x.expected}`} caption={t("decd.decided.tests")} />
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          ) : null}
          {d.observed.length ? (
            <div>
              <h3 className="text-data font-semibold">{t("decd.observed")}</h3>
              <p className="text-caption text-muted-foreground">{t("decd.observed.help")}</p>
              <ul className="mt-1 list-disc pl-5 text-data">{d.observed.map((o) => <li key={o}>{o}</li>)}</ul>
            </div>
          ) : null}
        </CardBody>
      </Card>
      {dec?.alternative ? (
        <Banner tone="info" title={t("decd.alternative")}>
          <p>{dec.alternative}</p>
        </Banner>
      ) : null}
      {dec?.obligations?.length ? (
        <Card>
          <CardHeader title={t("decd.obligations")} />
          <CardBody>
            <ul className="list-disc pl-5 text-body">{dec.obligations.map((o, i) => <li key={i}>{obligationText(o)}</li>)}</ul>
          </CardBody>
        </Card>
      ) : null}
      <Card>
        <CardHeader title={t("decd.released")} />
        <CardBody>
          {rel ? (
            <DefinitionList
              items={[
                { term: t("decd.released.status"), detail: rel.status },
                { term: t("decd.released.bytes"), detail: formatBytes(rel.bytes) },
                ...(rel.redacted !== undefined ? [{ term: t("decd.released.redacted"), detail: formatNumber(rel.redacted) }] : []),
                ...(rel.removed?.length ? [{ term: t("decd.released.removed"), detail: rel.removed.join(", ") }] : []),
                { term: t("decd.released.latency"), detail: `${rel.latency_ms} ms` },
                ...(rel.upstream_status ? [{ term: t("decd.released.upstream"), detail: rel.upstream_status }] : []),
                ...(rel.note ? [{ term: t("decd.released.note"), detail: rel.note }] : []),
              ]}
            />
          ) : (
            <p className="text-data text-muted-foreground">{t("decd.released.none")}</p>
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("decd.record")} />
        <CardBody>
          <DefinitionList
            items={[
              { term: t("decd.record.id"), detail: <Mono>{d.id}</Mono> },
              ...(dec?.request_digest ? [{ term: t("decd.record.digest"), detail: <Mono>{dec.request_digest}</Mono> }] : []),
              ...(dec?.evidence ? [{ term: t("decd.record.evidence"), detail: <Mono>{dec.evidence}</Mono> }] : []),
            ]}
          />
          <p className="mt-3 text-data text-muted-foreground">{t("explore.noValues")} <Link to="/audit" className="text-primary underline">{t("nav.audit")}</Link></p>
        </CardBody>
      </Card>
    </div>
  );
}
