import { Badge, Mono } from "@/components/ui";
import { t, tn } from "@/i18n";
import type { Schemas } from "@/lib/api";
import { formatBytes, formatNumber } from "@/lib/format";
import { DefinitionList, Time } from "@/components/data";
import { Card, CardBody, CardHeader } from "@/components/ui";
import { Banner } from "@/components/feedback";

export type Source = Schemas["Source"];
export type Descriptor = Schemas["Descriptor"];
export type Scan = Schemas["Scan"];

/** Inspection states of a source's objects, kept apart so that unknown never reads as clean. */
export function CoverageChips({ counts }: { counts?: Schemas["ObjectCounts"] }) {
  if (!counts || counts.objects === 0) return <span className="text-muted-foreground">{t("coverage.none")}</span>;
  const c = counts.content ?? {};
  const unreadable = (c.denied ?? 0) + (c.unreadable ?? 0);
  const chips: { key: string; text: string; tone: "good" | "caution" | "bad" | "neutral" }[] = [];
  if (c.complete) chips.push({ key: "i", text: t("coverage.inspected", { n: formatNumber(c.complete) }), tone: "good" });
  if (c.sampled) chips.push({ key: "s", text: t("coverage.sampled", { n: formatNumber(c.sampled) }), tone: "caution" });
  if (c.partial) chips.push({ key: "p", text: t("coverage.partial", { n: formatNumber(c.partial) }), tone: "caution" });
  if (unreadable) chips.push({ key: "u", text: t("coverage.unreadable", { n: formatNumber(unreadable) }), tone: "bad" });
  if (c.encrypted) chips.push({ key: "e", text: t("coverage.encrypted", { n: formatNumber(c.encrypted) }), tone: "bad" });
  if (c.unsupported) chips.push({ key: "n", text: t("coverage.unsupported", { n: formatNumber(c.unsupported) }), tone: "bad" });
  if (counts.stale) chips.push({ key: "t", text: t("coverage.stale", { n: formatNumber(counts.stale) }), tone: "caution" });
  if (counts.missing) chips.push({ key: "m", text: t("coverage.missing", { n: formatNumber(counts.missing) }), tone: "caution" });
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <span className="mr-1 text-data text-muted-foreground tabular-nums">{tn("coverage.objects", counts.objects)}</span>
      {chips.map((x) => (
        <Badge key={x.key} tone={x.tone}>
          {x.text}
        </Badge>
      ))}
    </div>
  );
}

export function ScanCounts({ counts }: { counts: Record<string, unknown> }) {
  const num = (k: string) => (typeof counts[k] === "number" ? (counts[k] as number) : undefined);
  const sum = (k: string) => {
    const v = counts[k];
    return v && typeof v === "object" ? Object.values(v as Record<string, number>).reduce((a, b) => a + (typeof b === "number" ? b : 0), 0) : undefined;
  };
  const items: [string, string | undefined][] = [
    [t("scan.count.listed"), fmt(num("listed"))],
    [t("scan.count.new"), fmt(num("new"))],
    [t("scan.count.changed"), fmt(num("changed"))],
    [t("scan.count.missing"), fmt(num("missing"))],
    [t("scan.count.inspected"), fmt(sum("inspected"))],
    [t("scan.count.unreadable"), fmt(sum("unreadable"))],
    [t("scan.count.findings"), fmt(num("findings_added"))],
    [t("scan.count.rows"), fmt(num("rows_read"))],
    [t("scan.count.bytes"), num("bytes_read") !== undefined ? formatBytes(num("bytes_read")) : undefined],
    [t("scan.count.principals"), fmt(num("principals"))],
    [t("scan.count.grants"), fmt(num("grants"))],
    [t("scan.count.accessGaps"), counts.access_gaps ? fmt(num("access_gaps")) : undefined],
    [t("scan.count.held"), counts.held ? fmt(num("held")) : undefined],
    [t("scan.count.dangling"), counts.dangling_access ? fmt(num("dangling_access")) : undefined],
  ];
  const shown = items.filter(([, v]) => v !== undefined);
  const gap = typeof counts.access_incomplete === "string" ? counts.access_incomplete : "";
  if (!shown.length && !gap) return null;
  return (
    <div className="grid gap-3">
    {num("access_gaps") ? <Banner tone="caution" title={t("uc.title")}><p>{t("uc.scan", { n: formatNumber(num("access_gaps") ?? 0) })}</p></Banner> : null}
    {gap ? <Banner tone="caution" title={t("scan.accessGap")}><p>{t("scan.accessGapBody", { detail: gap })}</p></Banner> : null}
    <dl className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-3 lg:grid-cols-4">
      {shown.map(([k, v]) => (
        <div key={k}>
          <dt className="text-caption text-muted-foreground">{k}</dt>
          <dd className="text-title font-semibold tabular-nums">{v}</dd>
        </div>
      ))}
    </dl>
    </div>
  );
}
const fmt = (n: number | undefined) => (n === undefined ? undefined : formatNumber(n));

export function GrantList({ permissions }: { permissions: Schemas["ConnectorPermission"][] }) {
  return (
    <ul className="grid gap-4">
      {permissions.map((p) => (
        <li key={p.operation} className="grid gap-1.5">
          <p className="text-data font-semibold">
            {t("wizard.connect.grantFor", { operation: p.operation })} {p.optional ? <Badge>{t("wizard.connect.optional")}</Badge> : null}
          </p>
          <pre className="overflow-x-auto rounded-control border border-border bg-muted p-3 font-mono text-data whitespace-pre-wrap break-all select-all">{p.grant}</pre>
          <p className="text-data text-muted-foreground">
            <span className="font-medium text-foreground">{t("wizard.connect.why")}: </span>
            {p.why}
          </p>
          {p.revoke ? (
            <p className="text-data text-muted-foreground">
              <span className="font-medium text-foreground">{t("wizard.connect.revoke")}: </span>
              <Mono>{p.revoke}</Mono>
            </p>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

/** The result of a connection check, with what a scan would read, keep and never send and its expected load. */
export function CheckPanel({ result, checkedAt }: { result?: Schemas["CheckResult"]; checkedAt?: string }) {
  if (!result) return null;
  const r = result.report;
  const f = result.data_flow;
  const e = result.estimate;
  return (
    <div className="grid gap-5">
      <Banner tone={result.ok ? "good" : "caution"} title={result.ok ? t("check.ok") : result.limited ? t("check.limited") : t("check.notOk")}>
        {result.limited && !result.ok ? <p>{t("check.limitedBody")}</p> : null}
        {result.error ? <p>{result.error.detail || result.error.code}</p> : null}
        {result.error?.code === "host_refused" ? <p>{t("host.refused")}</p> : null}
        {checkedAt ? <p className="text-data text-muted-foreground">{t("check.when", { when: new Date(checkedAt).toLocaleString() })}</p> : null}
      </Banner>
      {r ? (
        <Card>
          <CardHeader level={3} title={t("check.title")} />
          <CardBody className="grid gap-4">
            <DefinitionList
              items={[
                { term: t("check.reachable"), detail: r.reachable ? t("yes") : t("no") },
                { term: t("check.identity"), detail: <Mono>{r.identity}</Mono> },
                ...(r.product ? [{ term: t("check.product"), detail: r.product }] : []),
                { term: t("check.readProof"), detail: <Mono>{r.read_proof}</Mono> },
              ]}
            />
            {r.missing?.length ? (
              <div>
                <h4 className="text-data font-semibold">{t("check.missing")}</h4>
                <p className="text-caption text-muted-foreground">{t("check.missingHelp")}</p>
                <ul className="mt-1 list-disc pl-5 text-data">
                  {r.missing.map((m) => (
                    <li key={m}>{m}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            {r.excess?.length ? (
              <div>
                <h4 className="text-data font-semibold">{t("check.excess")}</h4>
                <p className="text-caption text-muted-foreground">{t("check.excessHelp")}</p>
                <ul className="mt-1 list-disc pl-5 text-data">
                  {r.excess.map((m) => (
                    <li key={m}>{m}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            {r.warnings?.length ? (
              <div>
                <h4 className="text-data font-semibold">{t("check.warnings")}</h4>
                <ul className="mt-1 list-disc pl-5 text-data">
                  {r.warnings.map((m) => (
                    <li key={m}>{m}</li>
                  ))}
                </ul>
              </div>
            ) : null}
          </CardBody>
        </Card>
      ) : null}
      {f ? (
        <Card>
          <CardHeader level={3} title={t("check.dataflow")} />
          <CardBody className="grid gap-4 md:grid-cols-3">
            <FlowList title={t("check.reads")} items={f.reads} />
            <FlowList title={t("check.keeps")} items={f.keeps} />
            <FlowList title={t("check.never")} items={f.never} />
            <p className="text-data text-muted-foreground md:col-span-3">
              <span className="font-medium text-foreground">{t("check.where")}: </span>
              {f.location}
            </p>
          </CardBody>
        </Card>
      ) : null}
      {e ? (
        <Card>
          <CardHeader level={3} title={t("check.estimate")} />
          <CardBody>
            <ul className="grid gap-1 text-body">
              <li>{e.objects_known ? t("check.estimate.objects", { n: formatNumber(e.objects) }) : t("check.estimate.objectsUnknown")}</li>
              <li>{e.bytes_known ? t("check.estimate.bytes", { size: formatBytes(e.bytes) }) : t("check.estimate.bytesUnknown")}</li>
              <li>{t("check.estimate.requests", { n: formatNumber(e.requests) })}</li>
            </ul>
          </CardBody>
        </Card>
      ) : null}
    </div>
  );
}

function FlowList({ title, items }: { title: string; items: string[] }) {
  return (
    <div>
      <h4 className="text-data font-semibold">{title}</h4>
      <ul className="mt-1 list-disc pl-5 text-data">
        {items.map((i) => (
          <li key={i}>{i}</li>
        ))}
      </ul>
    </div>
  );
}

export function SourceFacts({ s }: { s: Source }) {
  return (
    <DefinitionList
      items={[
        { term: t("source.fact.kind"), detail: s.kind },
        { term: t("source.fact.environment"), detail: s.environment },
        { term: t("source.fact.readMode"), detail: t(`wizard.scope.mode.${s.read_mode as "sample"}`) },
        { term: t("source.fact.schedule"), detail: t(`wizard.load.schedule.${s.schedule as "manual"}`) },
        { term: t("source.fact.created"), detail: <Time value={s.created_at} /> },
        { term: t("source.fact.discovered"), detail: <Time value={s.discovered_at} /> },
        ...(s.changes_at ? [{ term: t("source.fact.changes"), detail: <Time value={s.changes_at} /> }] : []),
        { term: t("source.fact.content"), detail: <Time value={s.content_at} /> },
        { term: t("source.fact.access"), detail: <Time value={s.access_at} /> },
        { term: t("source.fact.checked"), detail: <Time value={s.checked_at} /> },
        { term: t("source.fact.version"), detail: s.version },
      ]}
    />
  );
}
