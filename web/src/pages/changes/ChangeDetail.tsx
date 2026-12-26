import { PrincipalMarks } from "@/components/PrincipalMarks";
import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DefinitionList, Time } from "@/components/data";
import { Dialog } from "@/components/Dialog";
import { Banner, Denied, ErrorState, InlineError, NeedsRole, PageSkeleton } from "@/components/feedback";
import { PageHeader } from "@/components/page";
import { useToast } from "@/components/toast";
import { Checkbox, Badge, Button, Card, CardBody, CardHeader, Field, Mono, ScrollRegion, Textarea } from "@/components/ui";
import { ApiError, api, type Schemas } from "@/lib/api";
import { relative } from "@/lib/format";
import { useGet } from "@/lib/query";
import { t, type MessageKey } from "@/i18n";
import { CasesAbout } from "@/pages/cases/CasesAbout";
import { ChangeState } from "./Changes";

type Change = Schemas["Change"];
const polling = ["planning", "executing", "applied"];
const reversible = ["verified", "unverified", "partial", "applied"];

/** The server's problem codes for changes, each with the next step. */
export function changeError(e: unknown): { text: string; reload: boolean } | null {
  if (!(e instanceof ApiError)) return null;
  const k = `chg.err.${e.code}` as MessageKey;
  return ["own_work", "plan_changed", "permission_gone", "wrong_state"].includes(e.code) ? { text: t(k), reload: e.code !== "own_work" } : null;
}

export function ChangeDetail() {
  const { id = "" } = useParams();
  const { can, session } = useSession();
  const q = useGet<Change>(can("changes.read") ? `/api/v1/changes/${id}` : null, undefined, { refetchInterval: (d) => (d && polling.includes(d.state) ? 2500 : false) });
  const [act, setAct] = useState<null | "approve" | "refuse" | "execute" | "pause" | "cancel" | "close" | "reverse">(null);
  if (!can("changes.read")) return <Denied permission="changes.read" />;
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const c = q.data;
  const mine = c.proposed_by === session?.user.name;
  const open = !c.closed_at && !["refused", "cancelled", "expired", "verified", "reversed"].includes(c.state);
  const plan = c.plan;
  const buttons: { key: NonNullable<typeof act>; label: string; perm: string; variant?: "primary" | "destructive-outline" }[] = [];
  if (c.state === "proposed") buttons.push({ key: "approve", label: t("chg.act.approve"), perm: "changes.approve", variant: "primary" }, { key: "refuse", label: t("chg.act.refuse"), perm: "changes.approve", variant: "destructive-outline" });
  if (c.state === "approved") buttons.push({ key: "execute", label: t("chg.act.execute"), perm: "changes.execute", variant: "primary" });
  if (c.state === "paused") buttons.push({ key: "execute", label: t("chg.act.continue"), perm: "changes.execute", variant: "primary" });
  if (c.state === "executing") buttons.push({ key: "pause", label: t("chg.act.pause"), perm: "changes.execute" });
  if (["planning", "proposed", "approved", "paused"].includes(c.state)) buttons.push({ key: "cancel", label: t("chg.act.cancel"), perm: "changes.propose", variant: "destructive-outline" });
  if (["partial", "unverified", "failed"].includes(c.state) && !c.closed_at) buttons.push({ key: "close", label: t("chg.act.close"), perm: "changes.approve" });
  if (reversible.includes(c.state) && !c.reversed_by) buttons.push({ key: "reverse", label: t("chg.act.reverse"), perm: "changes.propose" });
  return (
    <div className="grid gap-5">
      <PageHeader
        title={c.title}
        intro={t("chg.by", { name: c.proposed_by, when: relative(c.proposed_at) })}
        crumbs={[{ to: "/changes", label: t("chg.back") }]}
        actions={<><Badge>{t(`chg.kind.${c.kind}`)}</Badge><ChangeState state={c.state} />{open ? <Badge tone="caution">{t("chg.open")}</Badge> : null}</>}
      />
      <Banner tone={c.state === "verified" ? "good" : ["partial", "unverified", "failed", "paused"].includes(c.state) ? "caution" : "info"} title={t(`chg.state.${c.state}`)}>
        <p>{t(`chg.help.${c.state}`)}</p>
        {c.outcome ? <p className="text-data">{t("chg.outcome")}: {c.outcome}</p> : null}
        {polling.includes(c.state) ? <p className="text-caption text-muted-foreground" role="status">{t("chg.waitPoll")}</p> : null}
      </Banner>
      {c.progress ? (
        <Banner tone="caution" title={t("chg.progress")}>
          <p>{t("chg.progress.body", { attempt: c.progress.attempt, of: c.progress.of, when: c.progress.next_at ? relative(c.progress.next_at) : "-" })}</p>
          {c.progress.problem ? <p>{t("chg.progress.problem", { problem: c.progress.problem })}</p> : null}
        </Banner>
      ) : null}
      {c.state === "proposed" && mine && can("changes.approve") ? <Banner tone="info">{t("chg.act.ownWorkHint")}</Banner> : null}
      <div className="flex flex-wrap items-center gap-2">
        {buttons.filter((b) => can(b.perm)).map((b) => (
          <Button key={b.key} variant={b.variant ?? "secondary"} onClick={() => setAct(b.key)}>{b.label}</Button>
        ))}
        {buttons.filter((b) => !can(b.perm)).slice(0, 1).map((b) => <NeedsRole key={b.key} permission={b.perm} />)}
      </div>

      <Card>
        <CardHeader title={t("chg.why")} />
        <CardBody className="grid gap-3">
          <p className="text-body">{c.reason}</p>
          <DefinitionList
            items={[
              { term: t("chg.col.source"), detail: <Link to={`/sources/${c.source_id}`} className="text-primary underline underline-offset-2">{c.source_name}</Link> },
              ...(c.reverses ? [{ term: t("chg.reverses"), detail: <Link to={`/changes/${c.reverses}`} className="text-primary underline underline-offset-2">{c.reverses}</Link> }] : []),
              ...(c.reversed_by ? [{ term: t("chg.reversedBy"), detail: <Link to={`/changes/${c.reversed_by}`} className="text-primary underline underline-offset-2">{c.reversed_by}</Link> }] : []),
            ]}
          />
        </CardBody>
      </Card>

      {plan ? (
        <Card>
          <CardHeader title={t("chg.plan")} />
          <CardBody className="grid gap-5">
            {plan.goal ? <p className="text-body">{t("chg.plan.goal", { action: t(`oa.action.${plan.goal.action as "read"}`).toLowerCase() })}{" "}<Link to={`/explore/objects/${plan.goal.object_id}/access/${encodeURIComponent(plan.goal.principal_id)}?action=${plan.goal.action}`} className="text-primary underline underline-offset-2">{t("chg.plan.goalLink")}</Link></p> : null}
            <DefinitionList
              items={[
                { term: t("chg.plan.account"), detail: <><Mono>{plan.identity}</Mono><span className="block text-caption text-muted-foreground">{t("chg.plan.accountHelp")}</span></> },
                ...(plan.collected_at ? [{ term: t("chg.plan.readLabel"), detail: <Time value={plan.collected_at} relativeToo /> }] : []),
                { term: t("chg.plan.canaryLabel"), detail: plan.canary ? t("chg.plan.canary", { n: plan.canary }) : t("chg.plan.noCanary") },
                { term: t("chg.plan.recovery"), detail: plan.recovery },
                { term: t("chg.plan.digest"), detail: <Mono>{c.digest}</Mono> },
              ]}
            />
            <div>
              <h3 className="mb-1 text-data font-semibold">{t("chg.plan.steps")}</h3>
              <ol className="grid gap-3">
                {plan.items.map((it) => (
                  <li key={it.id} className="rounded-control border border-border p-3">
                    <p className="text-body">{it.text}</p>
                    <p className="mt-1 text-caption text-muted-foreground">{t("chg.plan.statement")}</p>
                    <ScrollRegion as="pre" label={t("chg.plan.statement")} className="overflow-x-auto rounded-control bg-muted p-2 font-mono text-caption whitespace-pre-wrap">{it.statement}</ScrollRegion>
                    <p className="mt-1 text-caption text-muted-foreground">{t("chg.plan.undo")}</p>
                    <ScrollRegion as="pre" label={t("chg.plan.undo")} className="overflow-x-auto rounded-control bg-muted p-2 font-mono text-caption whitespace-pre-wrap">{it.undo}</ScrollRegion>
                  </li>
                ))}
              </ol>
            </div>
            <div>
              <h3 className="mb-1 text-data font-semibold">{t("chg.plan.loses")}</h3>
              {plan.impact?.losses.length ? (
                <ul className="list-disc pl-5 text-data">{plan.impact.losses.map((l, i) => <li key={i}>{t("chg.plan.loss", { who: l.principal.name, path: l.path, before: l.before, after: l.after })} <PrincipalMarks p={l.principal} /></li>)}</ul>
              ) : <p className="text-data text-muted-foreground">{t("chg.plan.losesNone")}</p>}
              {plan.impact?.unconfirmed ? <Banner tone="caution">{t("uc.plan")}</Banner> : null}
              {plan.impact && !plan.impact.complete ? <p className="text-data text-caution">{t("chg.plan.losesIncomplete")}</p> : null}
            </div>
            <div>
              <h3 className="mb-1 text-data font-semibold">{t("chg.plan.keeps")}</h3>
              {plan.keeps.length ? (
                <ul className="list-disc pl-5 text-data">{plan.keeps.map((k, i) => <li key={i}>{t("chg.plan.keep", { who: k.principal.name, state: k.state, path: k.path })} <PrincipalMarks p={k.principal} /></li>)}</ul>
              ) : <p className="text-data text-muted-foreground">{t("chg.plan.keepsNone")}</p>}
            </div>
          </CardBody>
        </Card>
      ) : null}

      {c.items?.length ? (
        <Card>
          <CardHeader title={t("chg.steps.title")} description={t("chg.steps", { done: c.steps_done, n: c.steps })} />
          <CardBody className="p-0">
            <ol>
              {c.items.map((it) => (
                <li key={it.id} className="border-b border-border px-5 py-3 last:border-0">
                  <p className="flex flex-wrap items-center gap-2 text-body">
                    <Badge tone={it.state === "done" || it.state === "already" ? "good" : ["conflict", "refused", "failed", "uncertain"].includes(it.state) ? "bad" : it.state === "sent" ? "caution" : "neutral"}>{t(`chg.step.${it.state}`)}</Badge>
                    <span className="min-w-0 flex-1">{it.text}</span>
                  </p>
                  {it.note ? <p className="mt-1 text-data text-muted-foreground">{it.note}</p> : null}
                  <p className="mt-1 text-caption text-muted-foreground">
                    {[it.attempts ? t("chg.step.attempts", { n: it.attempts }) : "", it.observed ? t(`chg.step.observed.${it.observed}`) : ""].filter(Boolean).join(" · ")}
                  </p>
                </li>
              ))}
            </ol>
          </CardBody>
        </Card>
      ) : null}

      <Card>
        <CardHeader title={t("chg.observed")} />
        <CardBody>
          {c.observed ? (
            <div className="grid gap-2 text-data">
              <p><Time value={c.observed.at} /></p>
              <p>{t("chg.observed.ended", { n: c.observed.ended })}</p>
              <p>{t("chg.observed.kept", { n: c.observed.kept })}</p>
              {c.observed.goal_state ? <p>{t("chg.observed.goal", { state: c.observed.goal_state })}</p> : null}
              {c.observed.unconfirmed?.length ? <div><p className="font-medium text-caution">{t("uc.observed")}</p><ul className="list-disc pl-5">{c.observed.unconfirmed.map((x) => <li key={x}>{x}</li>)}</ul></div> : null}
              {c.observed.lost.length ? <div><p className="font-medium text-destructive">{t("chg.observed.lost")}</p><ul className="list-disc pl-5">{c.observed.lost.map((x) => <li key={x}>{x}</li>)}</ul></div> : null}
              {c.observed.still_there.length ? <div><p className="font-medium text-destructive">{t("chg.observed.still")}</p><ul className="list-disc pl-5">{c.observed.still_there.map((x) => <li key={x}>{x}</li>)}</ul></div> : null}
            </div>
          ) : <p className="text-data text-muted-foreground">{t("chg.observed.none")}</p>}
        </CardBody>
      </Card>

      <CasesAbout refId={c.id} kind="change" />

      <Card>
        <CardHeader title={t("chg.history")} />
        <CardBody>
          <ol className="grid gap-2 text-data">
            {(c.events ?? []).map((e, i) => (
              <li key={i}>
                <Time value={e.at} /> · {e.event}{e.by ? ` ${t("chg.event.by", { name: e.by })}` : ""}{e.note ? `: ${e.note}` : ""}
              </li>
            ))}
          </ol>
        </CardBody>
      </Card>

      {act ? <ActionDialog change={c} kind={act} onClose={() => setAct(null)} onDone={() => { setAct(null); void q.refetch(); }} /> : null}
    </div>
  );
}

function ActionDialog({ change, kind, onClose, onDone }: { change: Change; kind: "approve" | "refuse" | "execute" | "pause" | "cancel" | "close" | "reverse"; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const nav = useNavigate();
  const qc = useQueryClient();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const needsText = kind !== "execute";
  // The source may also stop answering after the plan was made. Then only the server knows.
  const [late, setLate] = useState(false);
  const unconfirmed = kind === "approve" && (late || !!change.plan?.impact?.unconfirmed);
  const [accepted, setAccepted] = useState(false);
  const base = `/api/v1/changes/${change.id}`;
  const title = kind === "approve" ? t("chg.act.approve.title") : kind === "refuse" ? t("chg.act.refuse.title") : t(`chg.act.${kind}.title` as "chg.act.cancel.title");
  const body = kind === "approve" ? t("chg.act.approve.body") : kind === "refuse" ? t("chg.act.refuse.body") : t(`chg.act.${kind}.body` as "chg.act.cancel.body");
  const submit = async () => {
    setBusy(true);
    setErr(null);
    try {
      if (kind === "approve" || kind === "refuse") {
        await api.post(`${base}/decision`, { approve: kind === "approve", digest: change.digest, note: reason.trim(), ...(unconfirmed ? { accept_unconfirmed: accepted } : {}) });
        toast(t(kind === "approve" ? "chg.act.done.approved" : "chg.act.done.refused"));
      } else if (kind === "execute") {
        await api.post(`${base}/execute`);
        toast(t("chg.act.done.executing"));
      } else if (kind === "reverse") {
        const out = await api.post<Change>(`${base}/reverse`, { reason: reason.trim() });
        toast(t("chg.act.done.reversal"));
        void qc.invalidateQueries({ queryKey: ["changes-open"] });
        nav(`/changes/${out.id}`);
        return;
      } else {
        await api.post(`${base}/${kind}`, { reason: reason.trim() });
        toast(t(kind === "pause" ? "chg.act.done.paused" : kind === "cancel" ? "chg.act.done.cancelled" : "chg.act.done.closed"));
      }
      void qc.invalidateQueries({ queryKey: ["changes-open"] });
      void qc.invalidateQueries({ queryKey: ["/api/v1/changes"] });
      onDone();
    } catch (e) {
      if (e instanceof ApiError && e.code === "unconfirmed_impact") setLate(true);
      else setErr(e);
      setBusy(false);
    }
  };
  const mapped = changeError(err);
  return (
    <Dialog open onClose={onClose} wide title={title} footer={<><Button onClick={onClose}>{t("action.cancel")}</Button><Button variant={kind === "approve" || kind === "execute" ? "primary" : "secondary"} loading={busy} disabled={(unconfirmed && !accepted) || (needsText && reason.trim().length < 3) || !!mapped} onClick={submit}>{kind === "execute" && change.state === "paused" ? t("chg.act.continue") : t(`chg.act.${kind === "reverse" ? "reverse" : kind}` as "chg.act.cancel")}</Button></>}>
      <div className="grid gap-4">
        <p className="text-body">{body}</p>
        {kind === "approve" || kind === "refuse" ? <p className="text-caption text-muted-foreground">{t("chg.act.digest")} <Mono>{change.digest}</Mono></p> : null}
        {needsText ? <Field label={kind === "approve" || kind === "refuse" ? t("chg.act.note") : t("chg.act.reason")} hint={t(kind === "approve" || kind === "refuse" ? "chg.act.noteHint" : "chg.act.reasonHint")}>{(p) => <Textarea {...p} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} />}</Field> : null}
        {unconfirmed ? <><Banner tone="caution">{t("uc.plan")}</Banner><Checkbox label={t("uc.accept")} checked={accepted} onChange={(e) => setAccepted(e.target.checked)} /></> : null}
        {mapped ? (
          <Banner tone="bad" actions={mapped.reload ? <Button onClick={() => { onClose(); onDone(); }}>{t("chg.err.reload")}</Button> : undefined}><p>{mapped.text}</p></Banner>
        ) : <InlineError error={err} />}
      </div>
    </Dialog>
  );
}
