import { PrincipalMarks } from "@/components/PrincipalMarks";
import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, Time, type Column, labelFor } from "@/components/data";
import { useUrlFilters } from "@/components/filters";
import { Banner, Denied, EmptyState } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { PageHeader, Tabs } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, Field, Input, Select, Textarea } from "@/components/ui";
import { ApiError, api, type Schemas } from "@/lib/api";
import { approvalEnd } from "@/lib/approvals";
import { useList, useGet } from "@/lib/query";
import { t } from "@/i18n";

type Approval = Schemas["AccessApproval"];
const states = ["asked", "approved", "refused", "ended", "expired"] as const;

export function approvalTone(s: string): "info" | "good" | "bad" | "neutral" | "caution" {
  return s === "approved" ? "good" : s === "asked" ? "info" : s === "refused" ? "bad" : "neutral";
}

function refusal(e: unknown, reload: () => void) {
  if (!(e instanceof ApiError) || (e.code !== "own_work" && e.code !== "wrong_state")) return null;
  return (
    <Banner tone="bad" actions={e.code === "wrong_state" ? <Button onClick={reload}>{t("ap.err.reload")}</Button> : undefined}>
      <p>{t(`ap.err.${e.code}`)}</p>
    </Banner>
  );
}

export function Approvals() {
  const { can } = useSession();
  const f = useUrlFilters(["state", "source"] as const);
  const qc = useQueryClient();
  const toast = useToast();
  const list = useList<Approval>(can("access.read") ? "/api/v1/access-approvals" : null, { state: f.values.state, source: f.values.source }, { refetchInterval: 20_000 });
  const sources = useGet<{ items: Schemas["Source"][] }>(can("sources.read") ? "/api/v1/sources" : null, { limit: 200 });
  const [dlg, setDlg] = useState<{ kind: "decide" | "end"; a: Approval } | null>(null);
  if (!can("access.read")) return <Denied permission="access.read" />;
  const refresh = () => qc.invalidateQueries({ queryKey: ["/api/v1/access-approvals"] });
  const cols: Column<Approval>[] = [
    {
      key: "account",
      header: t("ap.col.account"),
      sticky: true,
      cell: (a) => (
        <div className="min-w-36">
          <Link to={`/principals/${encodeURIComponent(a.principal.id)}`} className="font-medium text-primary underline-offset-2 hover:underline">{a.principal.name}</Link>
          <p className="text-caption text-muted-foreground">{labelFor("oa.kind", a.principal.kind)}</p>
          <PrincipalMarks p={a.principal} />
        </div>
      ),
    },
    {
      key: "state",
      header: t("ap.col.state"),
      cell: (a) => (
        <div className="max-w-xs min-w-40">
          <Badge tone={approvalTone(a.state)}>{t(`ap.state.${a.state}`)}</Badge>
          <p className="mt-1 text-caption text-muted-foreground">{t("ap.askedBy", { name: a.asked_by })}{a.decided_by ? ` · ${t("ap.decidedBy", { name: a.decided_by })}` : ""}{a.ended_by ? ` · ${t("ap.endedBy", { name: a.ended_by })}` : ""}</p>
        </div>
      ),
    },
    { key: "object", header: t("ap.col.object"), cell: (a) => <Link to={`/explore/objects/${a.object_id}/access/${encodeURIComponent(a.principal.id)}?action=${a.action}`} className="block min-w-32 text-primary underline-offset-2 [overflow-wrap:anywhere] hover:underline">{a.path}</Link> },
    { key: "action", header: t("ap.col.action"), hideBelow: "md", cell: (a) => t(`oa.action.${a.action}`) },
    { key: "why", header: t("ap.col.why"), hideBelow: "lg", cell: (a) => <span className="block max-w-sm">{a.reason}</span> },
    { key: "until", header: t("ap.col.until"), hideBelow: "sm", cell: (a) => <Time value={a.until} /> },
    {
      key: "do",
      header: t("ap.col.do"),
      cell: (a) => (
        <div className="flex flex-wrap gap-2">
          {a.state === "asked" && can("changes.approve") ? <Button size="sm" variant="primary" onClick={() => setDlg({ kind: "decide", a })}>{t("ap.decide")}</Button> : null}
          {a.state === "approved" ? <Button size="sm" onClick={() => setDlg({ kind: "end", a })}>{t("ap.end")}</Button> : null}
        </div>
      ),
    },
  ];
  return (
    <div>
      <PageHeader title={t("ap.title")} intro={t("ap.intro")} />
      <Tabs label={t("pr.nav")} items={[{ to: "/principals", label: t("pr.tab.accounts"), end: true }, { to: "/principals/identities", label: t("pr.tab.identities") }, { to: "/approvals", label: t("ap.tab.approvals") }]} />
      <Card>
        <form role="search" className="grid gap-3 border-b border-border p-4 sm:grid-cols-3" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("ap.filter.state")}>
            {(p) => (
              <Select {...p} value={f.values.state} onChange={(e) => f.set({ state: e.target.value })}>
                <option value="">{t("filter.any")}</option>
                {states.map((s) => <option key={s} value={s}>{t(`ap.state.${s}`)}</option>)}
              </Select>
            )}
          </Field>
          {can("sources.read") ? (
            <Field label={t("cs.filter.source")}>
              {(p) => (
                <Select {...p} value={f.values.source} onChange={(e) => f.set({ source: e.target.value })}>
                  <option value="">{t("filter.any")}</option>
                  {(sources.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
                </Select>
              )}
            </Field>
          ) : null}
        </form>
        <DataTable rows={list.items} columns={cols} rowKey={(a) => a.id} caption={t("ap.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("ap.empty")}>{t("ap.emptyBody")}</EmptyState>} footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} />
      </Card>
      {dlg?.kind === "decide" ? <DecideDialog a={dlg.a} onClose={() => setDlg(null)} reload={() => { setDlg(null); void refresh(); }} onDone={async (m) => { toast(m); setDlg(null); await refresh(); }} /> : null}
      {dlg?.kind === "end" ? <EndDialog a={dlg.a} onClose={() => setDlg(null)} reload={() => { setDlg(null); void refresh(); }} onDone={async () => { toast(t("ap.end.done")); setDlg(null); await refresh(); }} /> : null}
    </div>
  );
}

function DecideDialog({ a, onClose, onDone, reload }: { a: Approval; onClose: () => void; onDone: (m: string) => Promise<void>; reload: () => void }) {
  const [approve, setApprove] = useState<boolean | null>(null);
  const [note, setNote] = useState("");
  return (
    <FormDialog
      title={t("ap.decide.title")}
      submitLabel={approve === false ? t("ap.decide.refuse") : t("ap.decide.approve")}
      destructive={approve === false}
      onClose={onClose}
      disabled={approve === null || note.trim().length < 3}
      explain={(e) => refusal(e, reload)}
      onSubmit={async () => {
        await api.post(`/api/v1/access-approvals/${a.id}/decision`, { approve, note: note.trim() });
        await onDone(t(approve ? "ap.decide.done.approved" : "ap.decide.done.refused"));
      }}
    >
      <p className="text-body">{t("ap.decide.body", { account: a.principal.name, action: t(`oa.action.${a.action}`).toLowerCase(), what: a.path, until: new Date(a.until).toLocaleDateString() })}</p>
      <p className="text-data text-muted-foreground">{t("ap.col.why")}: {a.reason}</p>
      <fieldset className="flex gap-4">
        <legend className="sr-only">{t("ap.decide.title")}</legend>
        <label className="flex items-center gap-2 text-body"><input type="radio" name="decision" checked={approve === true} onChange={() => setApprove(true)} />{t("ap.decide.approve")}</label>
        <label className="flex items-center gap-2 text-body"><input type="radio" name="decision" checked={approve === false} onChange={() => setApprove(false)} />{t("ap.decide.refuse")}</label>
      </fieldset>
      <Field label={t("ap.decide.note")}>{(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />}</Field>
    </FormDialog>
  );
}

function EndDialog({ a, onClose, onDone, reload }: { a: Approval; onClose: () => void; onDone: () => Promise<void>; reload: () => void }) {
  const [note, setNote] = useState("");
  return (
    <FormDialog
      title={t("ap.end.title")}
      submitLabel={t("ap.end")}
      destructive
      onClose={onClose}
      disabled={note.trim().length < 3}
      explain={(e) => refusal(e, reload)}
      onSubmit={async () => {
        await api.post(`/api/v1/access-approvals/${a.id}/end`, { note: note.trim() });
        await onDone();
      }}
    >
      <p className="text-body">{t("ap.end.body")}</p>
      <Field label={t("ap.end.note")}>{(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />}</Field>
    </FormDialog>
  );
}

/** "This access is intended": asks somebody responsible to approve one access for a while. */
export function AskApprovalDialog({ explanation, action, onClose }: { explanation: Schemas["AccessExplanation"]; action: string; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [reason, setReason] = useState("");
  const [date, setDate] = useState("");
  const end = approvalEnd(date);
  const err = end?.problem ? t(end.problem === "past" ? "ap.ask.past" : "ap.ask.far") : undefined;
  const what = explanation.path;
  const account = explanation.principal.name;
  return (
    <FormDialog
      wide
      title={t("ap.ask.title")}
      submitLabel={t("ap.ask.submit")}
      onClose={onClose}
      disabled={reason.trim().length < 3 || !end || !!end.problem}
      onSubmit={async () => {
        await api.post("/api/v1/access-approvals", { action, object_id: explanation.object_id, principal_id: explanation.principal.id, reason: reason.trim(), until: end?.iso });
        await qc.invalidateQueries({ queryKey: ["/api/v1/access-approvals"] });
        toast(t("ap.ask.done"));
        onClose();
      }}
    >
      <p className="text-body">{t("ap.ask.body", { account, action: t(`oa.action.${action as "read"}`).toLowerCase(), what })}</p>
      <Field label={t("ap.ask.reason")} hint={t("ap.ask.reasonHint")}>{(p) => <Textarea {...p} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} />}</Field>
      <Field label={t("ap.ask.until")} hint={t("ap.ask.untilHint")} error={err} className="max-w-xs">{(p) => <Input {...p} type="date" value={date} onChange={(e) => setDate(e.target.value)} />}</Field>
    </FormDialog>
  );
}
