import { Link } from "react-router-dom";
import { CopyButton, DataTable, Time, type Column } from "@/components/data";
import { Banner, ErrorState, PageSkeleton } from "@/components/feedback";
import { Badge, Card, CardBody, CardHeader, Mono, ScrollRegion } from "@/components/ui";
import { type Schemas } from "@/lib/api";
import { commands, runTime, type Run } from "@/lib/backup";
import { formatBytes, formatNumber } from "@/lib/format";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";

function Cmd({ label, text }: { label: string; text: string }) {
  return (
    <div className="grid gap-1.5">
      <p className="text-data font-medium">{label}</p>
      <ScrollRegion as="pre" label={label} className="overflow-x-auto rounded-control bg-muted p-3 font-mono text-data whitespace-pre-wrap break-all">{text}</ScrollRegion>
      <div><CopyButton value={text} /></div>
    </div>
  );
}

function Last({ title, run, none }: { title: string; run?: Run; none: string }) {
  return (
    <div className="rounded-panel border border-border bg-card p-4">
      <h3 className="text-data font-medium text-muted-foreground">{title}</h3>
      {run?.finished_at ? (
        <p className="mt-1 text-body">{t("bk.age", { when: "", size: formatBytes(run.bytes), place: run.place })}<Time value={run.finished_at} relativeToo /></p>
      ) : (
        <p className="mt-1 text-body">{none}</p>
      )}
    </div>
  );
}

export function Backups() {
  const q = useGet<Schemas["Backups"]>("/api/v1/backups", undefined, { refetchInterval: 30_000 });
  if (q.isPending) return <PageSkeleton />;
  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const b = q.data as Schemas["Backups"];
  const cols: Column<Run>[] = [
    { key: "kind", header: t("bk.col.kind"), sticky: true, cell: (r) => t(`bk.kind.${r.kind}`) },
    { key: "when", header: t("bk.col.when"), cell: (r) => <Time value={r.started_at} /> },
    { key: "state", header: t("bk.col.state"), cell: (r) => <Badge tone={r.state === "done" ? "good" : r.state === "failed" ? "bad" : "info"}>{t(`bk.state.${r.state}`)}</Badge> },
    { key: "took", header: t("bk.col.took"), hideBelow: "sm", cell: (r) => runTime(r) },
    { key: "size", header: t("bk.col.size"), hideBelow: "md", cell: (r) => (r.bytes ? `${formatBytes(r.bytes)}${r.rows ? `, ${t("bk.rows", { n: formatNumber(r.rows) })}` : ""}` : "") },
    { key: "place", header: t("bk.col.place"), hideBelow: "md", cell: (r) => <Mono className="break-all">{r.place}</Mono> },
    { key: "keys", header: t("bk.col.keys"), hideBelow: "lg", cell: (r) => (r.recovery_keys?.length ? <span className="grid gap-0.5">{r.recovery_keys.map((k) => <Mono key={k}>{k}</Mono>)}</span> : "") },
    { key: "problem", header: t("bk.col.problem"), cell: (r) => (r.problem ? <span className="block max-w-xs text-destructive">{r.problem}</span> : "") },
  ];
  return (
    <div className="grid gap-5">
      <p className="max-w-3xl text-body text-muted-foreground">{t("bk.intro")}</p>
      <Banner tone={b.protected ? "good" : "bad"} title={b.protected ? t("bk.protected") : t("bk.unprotected")}>
        <p>{b.protected ? t("bk.protectedBody") : t("bk.unprotectedBody")}</p>
        {b.problems.length ? <><p className="font-medium">{t("bk.problems")}</p><ul className="list-disc pl-5">{b.problems.map((p) => <li key={p}>{p}</li>)}</ul></> : null}
      </Banner>
      <div className="grid gap-3 sm:grid-cols-2">
        <Last title={t("bk.lastGood")} run={b.last_backup} none={t("bk.lastGoodNone")} />
        <Last title={t("bk.lastDrill")} run={b.last_drill} none={t("bk.lastDrillNone")} />
      </div>
      <Card>
        <CardHeader title={t("bk.runs")} description={t("bk.runsIntro")} />
        <CardBody className="p-0">
          <DataTable rows={b.runs} columns={cols} rowKey={(r) => `${r.backup_id}${r.kind}${r.started_at}`} caption={t("bk.table")} empty={<div className="p-5"><p className="font-medium">{t("bk.empty")}</p><p className="text-data text-muted-foreground">{t("bk.emptyBody")}</p></div>} />
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("bk.cmd.title")} description={t("bk.cmd.intro")} />
        <CardBody className="grid gap-6">
          <section className="grid gap-3">
            <h3 className="text-title font-semibold">{t("bk.cmd.key")}</h3>
            <p className="text-data text-muted-foreground">{t("bk.cmd.keyBody")}</p>
            <Cmd label={t("bk.cmd.oneKey")} text={commands.newKey} />
            <p className="text-data text-muted-foreground">{t("bk.cmd.shares")}</p>
            <Cmd label={t("bk.cmd.splitKey")} text={commands.newKeyShares} />
          </section>
          <section className="grid gap-3">
            <h3 className="text-title font-semibold">{t("bk.cmd.write")}</h3>
            <Cmd label={t("bk.cmd.start")} text={commands.start} />
            <p className="text-data text-muted-foreground">{t("bk.cmd.ownBody")}</p>
            <Cmd label={t("bk.cmd.own")} text={`${commands.grant}\n\n${commands.create}`} />
            <p className="text-data text-muted-foreground">{t("bk.cmd.how")}</p>
          </section>
          <section className="grid gap-3">
            <h3 className="text-title font-semibold">{t("bk.cmd.check")}</h3>
            <p className="text-data text-muted-foreground">{t("bk.cmd.checkBody")}</p>
            <Cmd label={t("bk.cmd.checkCommands")} text={`${commands.list}\n${commands.check}\n${commands.drill}`} />
            <Cmd label={t("bk.cmd.drillStart")} text={commands.drillStart} />
          </section>
          <section className="grid gap-3">
            <h3 className="text-title font-semibold">{t("bk.cmd.restore")}</h3>
            <p className="text-data text-muted-foreground">{t("bk.cmd.restoreBody")} <Link to="/settings/restore" className="text-primary underline underline-offset-2">{t("bk.link.restore")}</Link></p>
            <Cmd label={t("bk.cmd.restoreStart")} text={commands.restoreStart} />
            <Cmd label={t("bk.cmd.restoreOwn")} text={commands.restoreOwn} />
          </section>
        </CardBody>
      </Card>
    </div>
  );
}
