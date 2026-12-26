import { useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, DefinitionList, Time, type Column } from "@/components/data";
import { DeliveryBadge, DeliveryLegend } from "@/components/delivery";
import { Banner, ErrorState, NeedsRole, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { PageHeader } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Field, Input, Select, Textarea, linkButtonClass } from "@/components/ui";
import { ApiError, api, seg, type Page, type Schemas } from "@/lib/api";
import { nextStep, problemWords, refusalOf, repairLink, staleRefusals, type Case } from "@/lib/cases";
import { approvalEnd } from "@/lib/approvals";
import { className, formatTime, relative, viewerZone } from "@/lib/format";
import { useGet } from "@/lib/query";
import { t, tn, type MessageKey } from "@/i18n";
import { PlanSteps } from "./PlanSteps";
import { CaseStateBadge, Deadline, SeverityBadge, roleWord } from "./parts";

type Dialogs = "take" | "over" | "fixed" | "close" | "exception" | "decide" | "assign" | "note" | "link";

/** The server's refusal for a case, in words with its next step. Anything else is shown as the server wrote it. */
export function refusalBanner(e: unknown, reload: () => void): ReactNode | null {
  if (!(e instanceof ApiError)) return null;
  const code = refusalOf(e.code);
  if (!code) return null;
  return (
    <Banner tone="bad" actions={staleRefusals.includes(code) ? <Button onClick={reload}>{t("cs.err.reload")}</Button> : undefined}>
      <p>{t(`cs.err.${code}`)}</p>
      {code === "already_taken" && e.detail ? <p className="text-data">{e.detail}</p> : null}
      {e.requestId ? <p className="text-caption text-muted-foreground">{t("state.requestId", { id: e.requestId })}</p> : null}
    </Banner>
  );
}

const linkTarget: Record<string, (ref: string) => string | null> = {
  change: (r) => `/changes/${seg(r)}`,
  object: (r) => `/explore/objects/${seg(r)}`,
  principal: (r) => `/principals/${seg(r)}`,
  case: (r) => `/cases/${seg(r)}`,
  decision: (r) => `/gateway/decisions/${seg(r)}`,
  external: (r) => (/^https?:\/\//.test(r) ? r : null),
};

export function CaseDetail() {
  const { id = "" } = useParams();
  const { can, session } = useSession();
  const qc = useQueryClient();
  const q = useGet<Case>(`/api/v1/cases/${id}`, undefined, { refetchInterval: (d) => (d && d.state === "fixed" && d.checkable ? 4000 : 15000) });
  const rules = useGet<Page<Schemas["CaseRule"]>>(can("cases.read") ? "/api/v1/case-rules" : null);
  const ruleTitle = rules.data?.items.find((r) => r.id === q.data?.rule)?.title;
  const [dlg, setDlg] = useState<Dialogs | null>(null);
  const [checking, setChecking] = useState(false);
  const [checkErr, setCheckErr] = useState<unknown>(null);
  const toast = useToast();
  if (q.isPending) return <PageSkeleton />;
  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const c = q.data as Case;
  const me = { name: session?.user.name ?? "" };
  const next = nextStep(c, me, can);
  const unfinished = ["open", "taken", "fixed"].includes(c.state);
  const mayAct = c.can_take || c.mine || can("cases.work");
  const reload = () => {
    setDlg(null);
    void q.refetch();
  };
  const done = (msg: string) => async () => {
    toast(msg);
    setDlg(null);
    await q.refetch();
    void qc.invalidateQueries({ queryKey: ["cases-waiting"] });
    void qc.invalidateQueries({ queryKey: ["/api/v1/cases"] });
  };
  const lookAgain = async () => {
    setChecking(true);
    setCheckErr(null);
    try {
      await api.post<Case>(`/api/v1/cases/${c.id}/check`);
      toast(t("cs.check.done"));
      await q.refetch();
    } catch (e) {
      setCheckErr(e);
    } finally {
      setChecking(false);
    }
  };
  const waitingForLook = c.state === "fixed" && c.checkable;
  const buttons: { key: string; label: string; onClick?: () => void; to?: string; primary?: boolean; loading?: boolean }[] = [];
  const primary = next.kind;
  if (mayAct && unfinished) {
    if (primary === "take") buttons.push({ key: "take", label: t("cs.next.take"), onClick: () => setDlg("take"), primary: true });
    if (primary === "propose_repair" && next.to) buttons.push({ key: "repair", label: t("cs.next.propose_repair"), to: next.to, primary: true });
    if (primary === "fixed") buttons.push({ key: "fixed", label: t("cs.next.fixed"), onClick: () => setDlg("fixed"), primary: true });
    if (primary === "look_again") buttons.push({ key: "check", label: t("cs.next.look_again"), onClick: lookAgain, primary: true, loading: checking });
    if (primary === "close") buttons.push({ key: "close", label: t("cs.next.close"), onClick: () => setDlg("close"), primary: true });
  }
  if (primary === "decide_exception") buttons.push({ key: "decide", label: t("cs.next.decide_exception"), onClick: () => setDlg("decide"), primary: true });
  const others: { key: string; label: string; onClick?: () => void; to?: string }[] = [];
  if (mayAct && unfinished) {
    const taken = c.state === "taken" || c.state === "fixed";
    if (taken && c.taken_by && c.taken_by !== me.name && c.can_take) others.push({ key: "over", label: t("cs.act.takeOver", { name: c.taken_by }), onClick: () => setDlg("over") });
    if (primary !== "take" && c.state === "open" && c.can_take) others.push({ key: "take", label: t("cs.act.take"), onClick: () => setDlg("take") });
    if (primary !== "fixed" && c.state !== "fixed") others.push({ key: "fixed", label: t("cs.act.fixed"), onClick: () => setDlg("fixed") });
    if (primary !== "look_again" && c.checkable) others.push({ key: "check", label: t("cs.act.check"), onClick: lookAgain });
    if (primary !== "close" && !(c.checkable && c.present)) others.push({ key: "close", label: t("cs.act.close"), onClick: () => setDlg("close") });
    if (!c.exception) others.push({ key: "exception", label: t("cs.act.exception"), onClick: () => setDlg("exception") });
    const repair = repairLink(c);
    if (primary !== "propose_repair" && repair && c.present) others.push({ key: "repair", label: t("cs.goal.repair"), to: repair });
    others.push({ key: "assign", label: t("cs.act.assign"), onClick: () => setDlg("assign") });
  }
  if (mayAct || can("cases.read")) {
    others.push({ key: "note", label: t("cs.act.note"), onClick: () => setDlg("note") }, { key: "link", label: t("cs.act.link"), onClick: () => setDlg("link") });
  }
  const untilWhen = c.exception?.until;
  const nextBody = (): string => {
    const k = `cs.next.${primary}Body` as MessageKey;
    if (primary === "decide_exception") return t(k, { who: c.exception?.asked_by ?? "", until: untilWhen ? new Date(untilWhen).toLocaleDateString() : "" });
    if (primary === "wait" && c.state === "accepted" && untilWhen) return t("cs.next.waitBody", { until: new Date(untilWhen).toLocaleDateString() });
    if (primary === "wait") return t("cs.next.waitPlain");
    return t(k);
  };
  return (
    <div className="grid gap-5">
      <PageHeader
        title={`${c.name} ${c.title}`}
        intro={c.summary}
        crumbs={[{ to: "/cases", label: t("cs.back") }]}
        actions={
          <>
            <SeverityBadge severity={c.severity} />
            <CaseStateBadge state={c.state} />
            {c.overdue ? <Badge tone="bad">{t("cs.overdue")}</Badge> : null}
            {c.reopened ? <Badge tone="caution">{tn("cs.reopened", c.reopened)}</Badge> : null}
          </>
        }
      />
      {q.error ? <Banner tone="caution" actions={<Button size="sm" onClick={() => q.refetch()}>{t("action.retry")}</Button>}>{t("state.staleHome")}</Banner> : null}

      <Banner tone={c.state === "verified" ? "good" : c.state === "closed" || c.state === "accepted" ? "info" : "caution"} title={t(`cs.state.${c.state}`)}>
        <p>{t(`cs.help.${c.state}`)}</p>
      </Banner>

      <Card>
        <CardHeader title={t("cs.look.title")} />
        <CardBody className="grid gap-2 text-body">
          <Look c={c} />
          {waitingForLook ? <p role="status" className="text-data text-muted-foreground">{t("cs.check.waiting")}</p> : null}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title={t("cs.next.title")} />
        <CardBody className="grid gap-3">
          <p className="text-body font-semibold">{t(`cs.next.${primary}` as MessageKey)}</p>
          <p className="max-w-3xl text-body text-muted-foreground">{primary === "take" && !c.can_take ? t("cs.next.takeWait") : nextBody()}</p>
          {c.exception ? <ExceptionNote c={c} /> : null}
          <div className="flex flex-wrap items-center gap-2">
            {buttons.map((b) =>
              b.to ? (
                <Link key={b.key} to={b.to} className={linkButtonClass(b.primary ? "primary" : "secondary")}>{b.label}</Link>
              ) : (
                <Button key={b.key} variant={b.primary ? "primary" : "secondary"} onClick={b.onClick} loading={b.loading}>{b.label}</Button>
              ),
            )}
          </div>
          {checkErr ? <ErrorOrRefusal error={checkErr} reload={reload} /> : null}
          {!mayAct && unfinished ? <NeedsRole permission="cases.work" /> : null}
          {others.length ? (
            <details className="text-data">
              <summary className="cursor-pointer font-medium">{t("cs.act.more")}</summary>
              <div className="mt-2 flex flex-wrap gap-2">
                {others.map((b) =>
                  b.to ? (
                    <Link key={b.key} to={b.to} className={linkButtonClass("secondary", "sm")}>{b.label}</Link>
                  ) : (
                    <Button key={b.key} size="sm" onClick={b.onClick}>{b.label}</Button>
                  ),
                )}
              </div>
            </details>
          ) : null}
        </CardBody>
      </Card>

      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader title={t("cs.wrong.title")} />
          <CardBody className="grid gap-3">
            <p className="text-body">{t("cs.wrong.since", { first: formatTime(c.first_seen_at), last: formatTime(c.last_seen_at) })}</p>
            <DefinitionList
              items={[
                { term: t("cs.wrong.source"), detail: c.source_id ? <Link to={`/sources/${c.source_id}`} className="text-primary underline underline-offset-2">{c.source_name}</Link> : "-" },
                { term: c.rule ? t("cs.wrong.rule") : t("cs.wrong.byRule"), detail: c.rule ? (ruleTitle ?? c.rule) : c.opened_by ? t("cs.wrong.byPerson", { name: c.opened_by }) : t("cs.wrong.byRule") },
                { term: t("cs.wrong.facts"), detail: <Facts c={c} /> },
              ]}
            />
            {c.facts.classes?.length ? <p className="text-data"><span className="font-medium">{t("cs.wrong.classes")}: </span>{c.facts.classes.map((x) => className(String(x))).join(", ")}</p> : null}
            {c.facts.examples?.length ? (
              <div>
                <p className="text-data font-medium">{t("cs.wrong.examples")}</p>
                <ul className="list-disc pl-5 text-data">
                  {c.facts.examples.map((x) => {
                    const to = linkTarget[x.type]?.(x.id);
                    return <li key={x.id}>{to && to.startsWith("/") ? <Link to={to} className="text-primary underline underline-offset-2">{x.text}</Link> : x.text}</li>;
                  })}
                </ul>
                <p className="text-caption text-muted-foreground">{t("cs.wrong.never")}</p>
              </div>
            ) : null}
          </CardBody>
        </Card>

        <Card>
          <CardHeader title={t("cs.now.title")} />
          <CardBody className="grid gap-3">
            {c.assignee_name ? (
              <p className="text-body font-medium">{c.state === "taken" || c.state === "fixed" ? t("cs.now.holder", { name: c.taken_by || c.assignee_name }) : t("cs.now.who", { name: c.assignee_name, role: roleWord(c.asked_as || "assigned") })}</p>
            ) : (
              <Banner tone="caution">{t("cs.now.nobody")}</Banner>
            )}
            <DefinitionList
              items={[
                ...(c.answer_by && c.state === "open" ? [{ term: t("cs.now.answerBy"), detail: <Deadline value={c.answer_by} /> }] : []),
                ...(c.fix_by && unfinished ? [{ term: t("cs.now.fixBy"), detail: <Deadline value={c.fix_by} /> }] : []),
                ...(c.plan && c.current_step && c.state === "open" ? [{ term: t("cs.now.step", { n: c.current_step, total: c.plan.steps.length }), detail: t("cs.now.next") }] : []),
              ]}
            />
            {c.state === "taken" || c.state === "fixed" ? <p className="text-data text-muted-foreground">{t("cs.now.stopped")}</p> : null}
            {c.overdue ? <p className="text-data font-medium text-destructive">{t("cs.now.late")}</p> : null}
            <p className="text-caption text-muted-foreground">{t("cs.now.tz", { zone: viewerZone() })}</p>
          </CardBody>
        </Card>
      </div>

      {c.goal ? (
        <Card>
          <CardHeader title={t("cs.goal.title")} />
          <CardBody className="grid gap-3">
            <p className="text-body">{t("cs.goal.body", { action: t(`oa.action.${(c.goal.action || "read") as "read"}`).toLowerCase() })}</p>
            <p className="text-data text-muted-foreground">{t("cs.goal.repairHelp")}</p>
            <div className="flex flex-wrap gap-2">
              <Link to={goalLink(c)} className={linkButtonClass("secondary")}>{t("cs.goal.explain")}</Link>
              {c.present && unfinished && can("changes.propose") ? <Link to={goalLink(c)} className={linkButtonClass(primary === "propose_repair" ? "primary" : "secondary")}>{t("cs.goal.repair")}</Link> : null}
            </div>
          </CardBody>
        </Card>
      ) : null}

      <Card>
        <CardHeader title={t("cs.plan.title")} description={t("cs.plan.intro")} />
        <CardBody>
          {c.plan ? <PlanSteps plan={c.plan} current={c.state === "open" ? c.current_step : undefined} /> : <p className="text-data text-muted-foreground">{t("cs.plan.none")}</p>}
        </CardBody>
      </Card>

      {can("activity.read") && (c.facts.principal_id || c.source_id) ? <p><Link to={c.facts.principal_id ? `/activity?principal_id=${c.facts.principal_id}` : `/activity?source_id=${c.source_id}`} className="text-primary underline underline-offset-2">{t("ac.link.case")}</Link></p> : null}
      <AskedCard c={c} />

      <Card>
        <CardHeader title={t("cs.links.title")} actions={mayAct || can("cases.read") ? <Button size="sm" onClick={() => setDlg("link")}>{t("cs.act.link")}</Button> : undefined} />
        <CardBody className="p-0">
          {c.links?.length ? (
            <ul>
              {c.links.map((l) => {
                const to = linkTarget[l.type]?.(l.ref) ?? null;
                return (
                  <li key={l.type + l.ref} className="flex flex-wrap items-center gap-2 border-b border-border px-5 py-3 text-body last:border-0">
                    <Badge>{t(`cs.links.${l.type}`)}</Badge>
                    {to && to.startsWith("/") ? <Link to={to} className="break-all text-primary underline underline-offset-2">{l.ref}</Link> : to ? <a href={to} rel="noreferrer noopener" className="break-all text-primary underline underline-offset-2">{l.ref}</a> : <span className="break-all">{l.ref}</span>}
                    {l.note ? <span className="text-data text-muted-foreground">{l.note}</span> : null}
                    <span className="ml-auto text-caption text-muted-foreground"><Time value={l.at} relativeToo /></span>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="p-5 text-data text-muted-foreground">{t("cs.links.none")}</p>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title={t("cs.history.title")} />
        <CardBody>
          {c.events?.length ? (
            <ol className="grid gap-2 text-data">
              {c.events.map((e, i) => (
                <li key={i}>
                  <Time value={e.at} /> · <span className="font-medium">{eventWords(e.event)}</span>
                  {e.by ? ` ${t("cs.history.by", { name: e.by })}` : ""}
                  {e.note ? <span className="text-muted-foreground">: {e.note}</span> : null}
                </li>
              ))}
            </ol>
          ) : (
            <p className="text-data text-muted-foreground">{t("cs.history.none")}</p>
          )}
        </CardBody>
      </Card>

      {dlg === "take" || dlg === "over" ? <TakeDialog c={c} over={dlg === "over"} onClose={() => setDlg(null)} reload={reload} done={done(t("cs.take.done"))} /> : null}
      {dlg === "fixed" ? <FixedDialog c={c} onClose={() => setDlg(null)} reload={reload} done={done(c.checkable ? t("cs.fixed.done") : t("cs.fixed.doneManual"))} /> : null}
      {dlg === "close" ? <CloseDialog c={c} onClose={() => setDlg(null)} reload={reload} done={done(t("cs.close.done"))} /> : null}
      {dlg === "exception" ? <ExceptionDialog c={c} onClose={() => setDlg(null)} reload={reload} done={done(t("cs.exception.done"))} /> : null}
      {dlg === "decide" ? <DecideDialog c={c} onClose={() => setDlg(null)} reload={reload} done={(m) => done(m)()} /> : null}
      {dlg === "assign" ? <AssignDialog c={c} onClose={() => setDlg(null)} reload={reload} done={done(t("cs.assign.done"))} /> : null}
      {dlg === "note" ? <NoteDialog c={c} onClose={() => setDlg(null)} reload={reload} done={done(t("cs.note.done"))} /> : null}
      {dlg === "link" ? <LinkDialog c={c} onClose={() => setDlg(null)} reload={reload} done={done(t("cs.link.done"))} /> : null}
    </div>
  );
}

function goalLink(c: Case): string {
  return c.goal ? `/explore/objects/${c.goal.object_id}/access/${encodeURIComponent(c.goal.principal_id)}?action=${c.goal.action || "read"}` : "/cases";
}

function eventWords(e: string): string {
  const k = `cs.event.${e}` as MessageKey;
  return t(k) === k ? e.replaceAll("_", " ") : t(k);
}

function ErrorOrRefusal({ error, reload }: { error: unknown; reload: () => void }) {
  return <>{refusalBanner(error, reload) ?? <Banner tone="bad">{error instanceof ApiError ? error.detail || error.message : t("state.error")}</Banner>}</>;
}

function Look({ c }: { c: Case }) {
  if (!c.checkable) return <p>{t("cs.look.unseeable")}</p>;
  if (!c.checked_at) return <><p>{t("cs.look.never")}</p><p className="text-data text-muted-foreground">{t("cs.look.fresh")}</p></>;
  const when = relative(c.checked_at);
  return (
    <>
      <p className={c.present ? "font-medium text-destructive" : "font-medium"}>{c.present ? t("cs.look.present", { when }) : t("cs.look.gone", { when, state: c.state === "verified" ? "" : t("cs.look.goneVerified") })}</p>
      <p className="text-data text-muted-foreground"><Time value={c.checked_at} /> · {t("cs.look.fresh")}</p>
    </>
  );
}

function Facts({ c }: { c: Case }) {
  const f = c.facts;
  const parts = [f.objects ? tn("cs.wrong.objects", f.objects) : "", f.identities ? tn("cs.wrong.identities", f.identities) : "", f.restricted ? tn("cs.wrong.restricted", f.restricted) : ""].filter(Boolean);
  if (!parts.length) return <>-</>;
  const text = parts.join(", ");
  return <>{f.at_least ? t("cs.wrong.atLeast", { what: text }) : text}</>;
}

function ExceptionNote({ c }: { c: Case }) {
  const x = c.exception;
  if (!x) return null;
  const until = new Date(x.until).toLocaleDateString();
  return (
    <div className="rounded-control border border-border bg-muted/40 p-3 text-data">
      <p className="font-medium">{x.approved_by ? t("cs.exception.approved", { name: x.approved_by, until }) : t("cs.exception.pending", { name: x.asked_by, until })}</p>
      <p className="text-muted-foreground">{t("cs.exception.reason.label")}: {x.reason}</p>
    </div>
  );
}

function AskedCard({ c }: { c: Case }) {
  const asked = c.asked ?? [];
  const msgs = c.deliveries ?? [];
  const cols: Column<Schemas["CaseAsked"]>[] = [
    { key: "who", header: t("cs.asked.col.who"), sticky: true, cell: (a) => a.name },
    { key: "role", header: t("cs.asked.col.role"), cell: (a) => roleWord(a.role) },
    { key: "step", header: t("cs.asked.col.step"), hideBelow: "sm", cell: (a) => a.step },
    { key: "at", header: t("cs.asked.col.at"), hideBelow: "sm", cell: (a) => <Time value={a.at} relativeToo /> },
    { key: "ch", header: t("cs.asked.col.channels"), cell: (a) => (a.channels?.length ? a.channels.join(", ") : t("cs.asked.inboxOnly")) },
  ];
  const mcols: Column<Schemas["CaseMessage"]>[] = [
    { key: "to", header: t("cs.msg.col.to"), sticky: true, cell: (m) => m.name || t("cs.msg.room") },
    { key: "ch", header: t("cs.msg.col.channel"), cell: (m) => (m.channel === "inbox" ? t("cs.msg.inbox") : m.channel) },
    {
      key: "state",
      header: t("cs.msg.col.state"),
      cell: (m) => (
        <div>
          <DeliveryBadge state={m.state} />
          {m.problem ? <p className="mt-1 max-w-xs text-caption text-muted-foreground">{problemWords(m.problem)}</p> : null}
        </div>
      ),
    },
    { key: "at", header: t("cs.msg.col.when"), hideBelow: "sm", cell: (m) => <Time value={m.at} /> },
    { key: "subject", header: t("cs.msg.col.subject"), hideBelow: "lg", cell: (m) => <span className="block max-w-sm">{m.subject}</span> },
  ];
  return (
    <>
      <Card>
        <CardHeader title={t("cs.asked.title")} description={t("cs.asked.intro")} />
        <CardBody className="p-0">
          <DataTable rows={asked} columns={cols} rowKey={(a) => a.user_id + a.step + a.at} caption={t("cs.asked.table")} empty={<p className="p-5 text-data text-muted-foreground">{t("cs.asked.none")}</p>} />
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("cs.msg.title")} description={t("cs.msg.intro")} />
        <CardBody className="grid gap-3 p-0">
          <DataTable rows={msgs} columns={mcols} rowKey={(m) => m.at + m.channel + (m.name ?? "") + m.subject} caption={t("cs.msg.table")} empty={<p className="p-5 text-data text-muted-foreground">{t("cs.msg.none")}</p>} />
          <div className="grid gap-2 px-5 pb-5">
            {msgs.some((m) => m.state === "failed") ? <p className="text-data text-muted-foreground">{t("cs.msg.failedHelp")}</p> : null}
            <DeliveryLegend />
          </div>
        </CardBody>
      </Card>
    </>
  );
}

interface DlgProps {
  c: Case;
  onClose: () => void;
  reload: () => void;
  done: () => void | Promise<void>;
}

function TakeDialog({ c, over, onClose, reload, done }: DlgProps & { over: boolean }) {
  return (
    <FormDialog
      title={t("cs.take.title")}
      submitLabel={over ? t("cs.act.takeOver", { name: c.taken_by ?? "" }) : t("cs.act.take")}
      onClose={onClose}
      explain={(e) => refusalBanner(e, reload)}
      onSubmit={async () => {
        await api.post(`/api/v1/cases/${c.id}/take`, { take_over: over });
        await done();
      }}
    >
      <p className="text-body">{t("cs.take.body")}</p>
      {over ? <p className="text-body">{t("cs.take.overBody", { name: c.taken_by ?? "" })}</p> : null}
    </FormDialog>
  );
}

function FixedDialog({ c, onClose, reload, done }: DlgProps) {
  const [note, setNote] = useState("");
  return (
    <FormDialog
      title={t("cs.fixed.title")}
      submitLabel={t("cs.act.fixed")}
      onClose={onClose}
      disabled={note.trim().length < 3}
      explain={(e) => refusalBanner(e, reload)}
      onSubmit={async () => {
        await api.post(`/api/v1/cases/${c.id}/fixed`, { note: note.trim() });
        await done();
      }}
    >
      <Banner tone="info">
        <p>{c.checkable ? t("cs.fixed.body") : t("cs.fixed.bodyManual")}</p>
      </Banner>
      <Field label={t("cs.fixed.note")} hint={t("cs.fixed.noteHint")}>{(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />}</Field>
    </FormDialog>
  );
}

function CloseDialog({ c, onClose, reload, done }: DlgProps) {
  const [note, setNote] = useState("");
  return (
    <FormDialog
      title={t("cs.close.title")}
      submitLabel={t("cs.act.close")}
      onClose={onClose}
      disabled={note.trim().length < 3}
      explain={(e) => refusalBanner(e, reload)}
      onSubmit={async () => {
        await api.post(`/api/v1/cases/${c.id}/close`, { note: note.trim() });
        await done();
      }}
    >
      <p className="text-body">{t("cs.close.body")}</p>
      <Field label={t("cs.close.note")}>{(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />}</Field>
    </FormDialog>
  );
}

export const exceptionEnd = approvalEnd;

function ExceptionDialog({ c, onClose, reload, done }: DlgProps) {
  const [reason, setReason] = useState("");
  const [date, setDate] = useState("");
  const end = exceptionEnd(date);
  const err = end?.problem ? t(end.problem === "past" ? "cs.exception.past" : "cs.exception.far") : undefined;
  return (
    <FormDialog
      title={t("cs.exception.title")}
      submitLabel={t("cs.exception.submit")}
      onClose={onClose}
      disabled={reason.trim().length < 3 || !end || !!end.problem}
      explain={(e) => refusalBanner(e, reload)}
      onSubmit={async () => {
        await api.post(`/api/v1/cases/${c.id}/exception`, { reason: reason.trim(), until: end?.iso });
        await done();
      }}
    >
      <p className="text-body">{t("cs.exception.body")}</p>
      <Field label={t("cs.exception.reason")}>{(p) => <Textarea {...p} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} />}</Field>
      <Field label={t("cs.exception.until")} hint={t("cs.exception.untilHint")} error={err} className="max-w-xs">{(p) => <Input {...p} type="date" value={date} onChange={(e) => setDate(e.target.value)} />}</Field>
    </FormDialog>
  );
}

function DecideDialog({ c, onClose, reload, done }: Omit<DlgProps, "done"> & { done: (msg: string) => void }) {
  const [note, setNote] = useState("");
  const [approve, setApprove] = useState<boolean | null>(null);
  const until = c.exception ? new Date(c.exception.until).toLocaleDateString() : "";
  return (
    <FormDialog
      title={t("cs.decide.title")}
      submitLabel={approve === false ? t("cs.decide.refuse") : t("cs.decide.approve")}
      destructive={approve === false}
      onClose={onClose}
      disabled={approve === null || note.trim().length < 3}
      explain={(e) => refusalBanner(e, reload)}
      onSubmit={async () => {
        await api.post(`/api/v1/cases/${c.id}/exception/decision`, { approve, note: note.trim() });
        done(approve ? t("cs.decide.approved") : t("cs.decide.refused"));
      }}
    >
      <p className="text-body">{t("cs.decide.body", { name: c.exception?.asked_by ?? "", until })}</p>
      <p className="text-data text-muted-foreground">{t("cs.exception.reason.label")}: {c.exception?.reason}</p>
      <fieldset className="flex gap-4">
        <legend className="sr-only">{t("cs.decide.title")}</legend>
        <label className="flex items-center gap-2 text-body"><input type="radio" name="decision" checked={approve === true} onChange={() => setApprove(true)} />{t("cs.decide.approve")}</label>
        <label className="flex items-center gap-2 text-body"><input type="radio" name="decision" checked={approve === false} onChange={() => setApprove(false)} />{t("cs.decide.refuse")}</label>
      </fieldset>
      <Field label={t("cs.decide.note")}>{(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />}</Field>
    </FormDialog>
  );
}

function AssignDialog({ c, onClose, reload, done }: DlgProps) {
  const { can } = useSession();
  const users = useGet<Page<Schemas["User"]>>(can("users.read") ? "/api/v1/users" : null, { limit: 200 });
  const [user, setUser] = useState("");
  const [note, setNote] = useState("");
  return (
    <FormDialog
      title={t("cs.assign.title")}
      submitLabel={t("cs.act.assign")}
      onClose={onClose}
      disabled={!user}
      explain={(e) => refusalBanner(e, reload)}
      onSubmit={async () => {
        await api.post(`/api/v1/cases/${c.id}/assign`, { user_id: user, note: note.trim() });
        await done();
      }}
    >
      <p className="text-body">{t("cs.assign.body")}</p>
      {can("users.read") ? (
        <Field label={t("cs.assign.who")}>
          {(p) => (
            <Select {...p} value={user} onChange={(e) => setUser(e.target.value)}>
              <option value="" />
              {(users.data?.items ?? []).filter((u) => u.status === "active").map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}
            </Select>
          )}
        </Field>
      ) : (
        <NeedsRole permission="users.read" />
      )}
      <Field label={t("cs.assign.note")} optional>{(p) => <Textarea {...p} rows={2} value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} />}</Field>
    </FormDialog>
  );
}

function NoteDialog({ c, onClose, reload, done }: DlgProps) {
  const [note, setNote] = useState("");
  return (
    <FormDialog
      title={t("cs.note.title")}
      submitLabel={t("cs.act.note")}
      onClose={onClose}
      disabled={note.trim().length < 1}
      explain={(e) => refusalBanner(e, reload)}
      onSubmit={async () => {
        await api.post(`/api/v1/cases/${c.id}/notes`, { note: note.trim() });
        await done();
      }}
    >
      <Field label={t("cs.note.field")} hint={t("cs.note.hint")}>{(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />}</Field>
    </FormDialog>
  );
}

function LinkDialog({ c, onClose, reload, done }: DlgProps) {
  const [type, setType] = useState<keyof typeof linkTarget>("change");
  const [ref, setRef] = useState("");
  const [note, setNote] = useState("");
  return (
    <FormDialog
      title={t("cs.link.title")}
      submitLabel={t("cs.act.link")}
      onClose={onClose}
      disabled={!ref.trim()}
      explain={(e) => refusalBanner(e, reload)}
      onSubmit={async () => {
        await api.post(`/api/v1/cases/${c.id}/links`, { type, ref: ref.trim(), note: note.trim() });
        await done();
      }}
    >
      <p className="text-body">{t("cs.link.body")}</p>
      <Field label={t("cs.link.type")}>
        {(p) => (
          <Select {...p} value={type} onChange={(e) => setType(e.target.value as typeof type)}>
            {Object.keys(linkTarget).map((k) => <option key={k} value={k}>{t(`cs.link.${k as "change"}`)}</option>)}
          </Select>
        )}
      </Field>
      <Field label={t("cs.link.ref")} hint={t("cs.link.refHint")}>{(p) => <Input {...p} value={ref} onChange={(e) => setRef(e.target.value)} maxLength={300} />}</Field>
      <Field label={t("cs.link.note")} optional>{(p) => <Input {...p} value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} />}</Field>
    </FormDialog>
  );
}
