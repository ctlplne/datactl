import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DefinitionList, StatusBadge, Time, DataTable, type Column } from "@/components/data";
import { ConfirmDialog, Dialog } from "@/components/Dialog";
import { Banner, Denied, ErrorState, InlineError, NeedsRole, PageSkeleton } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Field, ScrollRegion, Select, Textarea, linkButtonClass } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { formatNumber } from "@/lib/format";
import { useGet } from "@/lib/query";
import { t, tn } from "@/i18n";
import { DeployDialog } from "@/pages/gateway/DeployDialog";
import { ChangeList } from "./PolicyDetail";

type Revision = Schemas["PolicyRevision"];

export function RevisionDetail() {
  const { id = "", revision = "" } = useParams();
  const n = Number(revision);
  const { can, session, rolesWith } = useSession();
  const revs = useGet<Page<Revision>>(can("policies.read") ? `/api/v1/policies/${id}/revisions` : null);
  const sets = useGet<Page<Schemas["PolicySet"]>>(can("policies.read") ? "/api/v1/policies" : null);
  const prev = revs.data?.items.filter((r) => r.revision < n).sort((a, b) => b.revision - a.revision)[0];
  const changes = useGet<{ changes: Schemas["PolicyChange"][] }>(prev ? `/api/v1/policies/${id}/revisions/${n}/changes` : null, prev ? { with: prev.revision } : undefined);
  const qc = useQueryClient();
  const toast = useToast();
  const [showSource, setShowSource] = useState(false);
  const [proposing, setProposing] = useState(false);
  const [deciding, setDeciding] = useState<null | "approve" | "reject">(null);
  const [deploy, setDeploy] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [note, setNote] = useState("");
  if (!can("policies.read")) return <Denied permission="policies.read" />;
  if (revs.isPending) return <PageSkeleton />;
  if (revs.error) return <ErrorState error={revs.error} onRetry={() => revs.refetch()} />;
  const r = revs.data.items.find((x) => x.revision === n);
  if (!r) return <ErrorState error={{ status: 404 }} />;
  const set = sets.data?.items.find((s) => s.id === id);
  const name = set?.name ?? r.title ?? id;
  const mine = r.created_by === session?.user.id;
  const errors = r.findings.filter((f) => f.severity === "error");
  const refresh = async () => {
    await Promise.all([revs.refetch(), sets.refetch()]);
    void qc.invalidateQueries({ queryKey: ["/api/v1/policies"] });
  };
  const approvers = rolesWith("policies.approve");

  const propose = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/api/v1/policies/${id}/revisions/${n}/propose`);
      toast(t("act.propose.done"));
      setProposing(false);
      await refresh();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const decide = async () => {
    if (!deciding) return;
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/api/v1/policies/${id}/revisions/${n}/decision`, { approve: deciding === "approve", digest: r.digest, note: note.trim() });
      toast(t(`act.decide.done.${deciding === "approve" ? "approved" : "rejected"}`));
      setDeciding(null);
      setNote("");
      await refresh();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid gap-5">
      <PageHeader
        title={t("rev.title", { name, n })}
        intro={t(`rev.status.${r.status}`)}
        crumbs={[{ to: "/policies", label: t("nav.policies") }, { to: `/policies/${id}`, label: name }]}
        actions={<StatusBadge status={r.status} />}
      />
      <div className="flex flex-wrap items-center gap-2">
        {r.status === "draft" && can("policies.author") ? (
          <Button variant="primary" onClick={() => { setErr(null); setProposing(true); }} disabled={errors.length > 0}>
            {t("act.propose")}
          </Button>
        ) : null}
        {r.status === "draft" && !can("policies.author") ? <NeedsRole permission="policies.author" /> : null}
        {r.status === "approved" && can("policies.deploy") ? (
          <Button variant="primary" onClick={() => setDeploy(true)}>
            {t("act.deploy")}
          </Button>
        ) : null}
        {r.status === "approved" && !can("policies.deploy") ? <NeedsRole permission="policies.deploy" /> : null}
        {can("policies.author") ? (
          <Link to={`/policies/${id}/edit`} className={linkButtonClass("secondary")}>
            {t("pdetail.edit")}
          </Link>
        ) : null}
      </div>
      {r.status === "draft" && errors.length ? <Banner tone="caution">{t("act.propose.hasErrors")}</Banner> : null}
      {r.status === "approved" ? <p className="text-data text-muted-foreground">{t("act.deploy.help")}</p> : null}

      {r.status === "proposed" ? (
        mine ? (
          <Banner tone="info" title={t("act.sod.title")}>
            <p>{t("act.sod.body")}</p>
            {approvers.length ? <p>{t("act.sod.roles", { roles: approvers.join(", ") })}</p> : null}
          </Banner>
        ) : can("policies.approve") ? (
          <Card>
            <CardHeader title={t("act.decide.title")} />
            <CardBody className="grid gap-3">
              <p className="text-body">{t("act.decide.approveBody")}</p>
              <p className="text-caption text-muted-foreground">
                {t("act.decide.digest")} <span className="font-mono break-all">{r.digest}</span>
              </p>
              <div className="flex flex-wrap gap-2">
                <Button variant="primary" onClick={() => { setErr(null); setDeciding("approve"); }}>{t("act.approve")}</Button>
                <Button variant="destructive-outline" onClick={() => { setErr(null); setDeciding("reject"); }}>{t("act.reject")}</Button>
              </div>
            </CardBody>
          </Card>
        ) : (
          <Banner tone="info" title={t("act.waiting")}>
            <NeedsRole permission="policies.approve" />
          </Banner>
        )
      ) : null}

      <Card>
        <CardHeader title={t("rev.rules")} />
        <CardBody className="p-0">
          {r.rules.length === 0 ? (
            <p className="p-5 text-body text-muted-foreground">{t("rev.rules.empty")}</p>
          ) : (
            <ol>
              {r.rules.map((x) => (
                <li key={x.id} className="border-b border-border px-5 py-3.5 last:border-0">
                  <p className="flex flex-wrap items-center gap-2 text-body font-semibold">
                    {x.title || x.id}
                    <Badge tone={x.effect === "allow" ? "good" : x.effect === "deny" ? "bad" : "caution"}>{t(`editor.rule.effect.${x.effect as "allow"}`)}</Badge>
                    <Badge>{x.tier}</Badge>
                    <Badge>{t(`mode.${x.mode as "enforce"}`)}</Badge>
                  </p>
                  <p className="mt-0.5 text-data text-muted-foreground">{x.sentence}</p>
                  <p className="mt-0.5 font-mono text-caption text-muted-foreground">{x.id}</p>
                </li>
              ))}
            </ol>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title={t("rev.findings")} />
        <CardBody>
          {r.findings.length ? (
            <ul className="grid gap-2">
              {r.findings.map((f, i) => (
                <li key={i} className="flex gap-2 text-data">
                  <Badge tone={f.severity === "error" ? "bad" : f.severity === "warning" ? "caution" : "neutral"}>{t(`check.severity.${f.severity as "warning"}`)}</Badge>
                  <span>
                    {f.message}
                    {f.rule_ids?.length ? <span className="ml-1 font-mono text-caption text-muted-foreground">({f.rule_ids.join(", ")})</span> : null}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-data text-muted-foreground">{t("rev.findings.none")}</p>
          )}
        </CardBody>
      </Card>

      {prev ? (
        <Card>
          <CardHeader title={t("rev.compare", { n: prev.revision })} />
          <CardBody>{changes.isPending ? null : changes.error ? <InlineError error={changes.error} /> : <ChangeList changes={changes.data?.changes ?? []} />}</CardBody>
        </Card>
      ) : null}

      {can("policies.author") ? <Simulation policy={id} revision={n} /> : null}

      <Card>
        <CardHeader title={t("rev.history")} />
        <CardBody className="grid gap-2 text-data">
          <p>{t("rev.history.written", { who: mine ? t("pdetail.you") : r.created_by, when: "" })}<Time value={r.created_at} /></p>
          {r.note ? <p>{t("rev.history.note", { note: r.note })}</p> : null}
          {r.proposed_at ? <p>{t("rev.history.proposed", { when: "" })}<Time value={r.proposed_at} /></p> : null}
          {r.decided_at ? (
            <p>
              {t("rev.history.decided", { status: t(`status.${r.status}`), who: r.decided_by === session?.user.id ? t("pdetail.you") : (r.decided_by ?? ""), when: "" })}
              <Time value={r.decided_at} />
              {r.decision_note ? ` · ${r.decision_note}` : ""}
            </p>
          ) : null}
          <p className="text-caption text-muted-foreground">
            {t("rev.history.digest")}: <span className="font-mono break-all">{r.digest}</span>
          </p>
          <div>
            <Button size="sm" onClick={() => setShowSource(!showSource)} aria-expanded={showSource}>
              {showSource ? t("rev.source.hide") : t("rev.source.show")}
            </Button>
          </div>
          {showSource ? <ScrollRegion as="pre" label={t("rev.source")} className="max-h-[32rem] overflow-auto rounded-control border border-border bg-muted p-3 font-mono text-caption">{r.source}</ScrollRegion> : null}
        </CardBody>
      </Card>

      <ConfirmDialog open={proposing} onClose={() => setProposing(false)} onConfirm={propose} title={t("act.propose.title")} body={t("act.propose.body")} confirmLabel={t("act.propose")} loading={busy} error={<InlineError error={err} />} />
      <Dialog
        open={!!deciding}
        onClose={() => setDeciding(null)}
        title={deciding === "reject" ? t("act.reject") : t("act.approve")}
        footer={
          <>
            <Button onClick={() => setDeciding(null)}>{t("action.cancel")}</Button>
            <Button variant={deciding === "reject" ? "destructive" : "primary"} onClick={decide} loading={busy} disabled={note.trim().length < 3}>
              {deciding === "reject" ? t("act.reject") : t("act.approve")}
            </Button>
          </>
        }
      >
        <div className="grid gap-3">
          <p>{deciding === "reject" ? t("act.decide.rejectBody") : t("act.decide.approveBody")}</p>
          <Field label={t("act.decide.note")} hint={t("act.decide.noteHint")}>
            {(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />}
          </Field>
          <InlineError error={err} />
        </div>
      </Dialog>
      <DeployDialog open={deploy} onClose={() => setDeploy(false)} policyId={id} policyName={name} revision={n} />
    </div>
  );
}

function Simulation({ policy, revision }: { policy: string; revision: number }) {
  const [days, setDays] = useState("7");
  const [result, setResult] = useState<Schemas["SimulationResult"] | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const run = async () => {
    setBusy(true);
    setErr(null);
    try {
      setResult(await api.post<Schemas["SimulationResult"]>(`/api/v1/policies/${policy}/revisions/${revision}/simulate`, { days: Number(days) }));
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const rep = result?.report;
  const groupCols = (): Column<Schemas["PolicyGroup"]>[] => [
    { key: "k", header: t("sim.col.key"), sticky: true, cell: (g) => <span className="break-all">{g.key}</span> },
    { key: "c", header: t("sim.col.changed"), align: "right", cell: (g) => formatNumber(g.changed) },
    { key: "b", header: t("sim.col.blocked"), align: "right", cell: (g) => formatNumber(g.newly_blocked) },
    { key: "a", header: t("sim.col.allowed"), align: "right", cell: (g) => formatNumber(g.newly_allowed) },
  ];
  return (
    <Card>
      <CardHeader title={t("sim.title")} description={t("sim.intro")} />
      <CardBody className="grid gap-4">
        <div className="flex flex-wrap items-end gap-3">
          <Field label={t("sim.days")}>
            {(p) => (
              <Select {...p} value={days} onChange={(e) => setDays(e.target.value)}>
                {[1, 7, 30, 90].map((d) => (
                  <option key={d} value={d}>
                    {tn("sim.days", d)}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Button onClick={run} loading={busy}>
            {t("sim.run")}
          </Button>
        </div>
        <InlineError error={err} />
        {result && rep ? (
          <div className="grid gap-4" aria-live="polite">
            {rep.total === 0 ? <Banner tone="info">{t("sim.none")}</Banner> : null}
            <p className="text-data text-muted-foreground">
              {t("sim.period", { from: new Date(result.from).toLocaleString(), to: new Date(result.to).toLocaleString() })} · {t("sim.against", { against: result.against })}
            </p>
            {result.sentence ? <p className="text-body"><span className="font-semibold">{t("sim.sentence")}: </span>{result.sentence}</p> : null}
            <DefinitionList
              items={[
                { term: t("sim.total"), detail: formatNumber(rep.total) },
                { term: t("sim.changed"), detail: formatNumber(rep.changed) },
                { term: t("sim.unchanged"), detail: formatNumber(rep.unchanged) },
                { term: t("sim.newlyBlocked"), detail: formatNumber(rep.newly_blocked) },
                { term: t("sim.newlyBlockedLegit"), detail: formatNumber(rep.newly_blocked_legitimate) },
                { term: t("sim.newlyAllowed"), detail: formatNumber(rep.newly_allowed) },
                { term: t("sim.unknown"), detail: `${formatNumber(rep.unknown_total)}` },
              ]}
            />
            {rep.transitions.length ? (
              <div>
                <h4 className="text-data font-semibold">{t("sim.transitions")}</h4>
                <ul className="mt-1 list-disc pl-5 text-data">
                  {rep.transitions.map((x, i) => (
                    <li key={i}>{t("sim.transition", { from: x.from, to: x.to, n: formatNumber(x.count) })}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            {rep.unknown_total ? (
              <div>
                <p className="text-data text-muted-foreground">{t("sim.unknownHelp")}</p>
                {rep.unknown_facts ? <ul className="mt-1 list-disc pl-5 text-data">{Object.entries(rep.unknown_facts).map(([k, v]) => <li key={k}>{t("sim.missingFacts")}: {k} ({v})</li>)}</ul> : null}
              </div>
            ) : null}
            {([["sim.byRule", rep.by_rule], ["sim.bySubject", rep.by_subject], ["sim.byDestination", rep.by_destination], ["sim.byClass", rep.by_class]] as const).map(([title, rows]) =>
              rows.length ? (
                <div key={title}>
                  <h4 className="mb-1 text-data font-semibold">{t(title)}</h4>
                  <DataTable rows={rows} columns={groupCols()} rowKey={(g) => g.key} caption={t(title)} />
                </div>
              ) : null,
            )}
          </div>
        ) : null}
      </CardBody>
    </Card>
  );
}
