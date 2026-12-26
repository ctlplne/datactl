import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, Route, Routes, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, DefinitionList, LoadMore, Time, TierBadge, type Column } from "@/components/data";
import { useUrlFilters } from "@/components/filters";
import { Banner, Denied, EmptyState, ErrorState, NeedsRole, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { PageHeader } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Field, Mono, Select, Textarea } from "@/components/ui";
import { ApiError, api, type Schemas } from "@/lib/api";
import { className, formatBytes } from "@/lib/format";
import { useGet, useList } from "@/lib/query";
import { t, tn, type MessageKey } from "@/i18n";

type Hold = Schemas["MailHold"];
const states = ["held", "released", "refused", "expired"] as const;

export function Mail() {
  const { can } = useSession();
  if (!can("mail.read")) return <Denied permission="mail.read" />;
  return (
    <Routes>
      <Route index element={<Holds />} />
      <Route path=":id" element={<HoldDetail />} />
    </Routes>
  );
}

function StateBadge({ state }: { state: Hold["state"] }) {
  return <Badge tone={state === "held" ? "info" : state === "released" ? "good" : state === "refused" ? "bad" : "neutral"}>{t(`ml.state.${state}`)}</Badge>;
}
export function codeWords(code: string): string {
  const k = `ml.code.${code}` as MessageKey;
  return t(k) === k ? code : t(k);
}

function Holds() {
  const f = useUrlFilters(["state"] as const);
  const state = f.values.state || "held";
  const list = useList<Hold>("/api/v1/mail-holds", { state: state === "any" ? "" : state }, { refetchInterval: 10_000 });
  const cols: Column<Hold>[] = [
    {
      key: "sender",
      header: t("ml.col.sender"),
      sticky: true,
      cell: (h) => (
        <div className="min-w-44">
          <Link to={`/mail/${h.id}`} className="font-medium text-primary [overflow-wrap:anywhere] underline-offset-2 hover:underline">{h.sender}</Link>
          <p className="text-caption text-muted-foreground">{codeWords(h.code)}</p>
        </div>
      ),
    },
    { key: "to", header: t("ml.col.recipients"), hideBelow: "sm", cell: (h) => <span className="block max-w-xs [overflow-wrap:anywhere]">{h.recipients?.[0]?.address}{(h.recipients?.length ?? 0) > 1 ? ` (+${(h.recipients?.length ?? 1) - 1})` : ""}</span> },
    { key: "why", header: t("ml.col.why"), hideBelow: "md", cell: (h) => (h.classes ?? []).map((c) => className(c)).join(", ") },
    { key: "state", header: t("ml.col.state"), cell: (h) => <span className="grid gap-1"><StateBadge state={h.state} />{h.copy_gone && h.state === "held" ? <Badge tone="caution">{t("ml.gone")}</Badge> : null}</span> },
    { key: "until", header: t("ml.col.until"), hideBelow: "lg", cell: (h) => <Time value={h.expires_at} relativeToo /> },
  ];
  return (
    <div>
      <PageHeader title={t("ml.title")} intro={t("ml.intro")} />
      <Card>
        <div className="border-b border-border p-4">
          <Field label={t("ml.filter")} className="max-w-xs">
            {(p) => (
              <Select {...p} value={state} onChange={(e) => f.set({ state: e.target.value === "held" ? "" : e.target.value })}>
                {states.map((s) => <option key={s} value={s}>{t(`ml.state.${s}`)}</option>)}
                <option value="any">{t("filter.any")}</option>
              </Select>
            )}
          </Field>
        </div>
        <DataTable rows={list.items} columns={cols} rowKey={(h) => h.id} caption={t("ml.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={state === "held" ? <EmptyState title={t("ml.empty")}>{t("ml.emptyBody")}</EmptyState> : <EmptyState title={t("ml.emptyOther")} />} footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} />
      </Card>
    </div>
  );
}

function HoldDetail() {
  const { id = "" } = useParams();
  const { can, session } = useSession();
  const toast = useToast();
  const qc = useQueryClient();
  const q = useGet<Hold>(`/api/v1/mail-holds/${id}`, undefined, { refetchInterval: (h) => (h && (h.state === "held" || !h.outcome) ? 5000 : false) });
  const [dlg, setDlg] = useState<null | "release" | "refuse">(null);
  if (q.isPending) return <PageSkeleton />;
  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const h = q.data as Hold;
  const open = h.state === "held";
  const own = h.needs_other && !!session && h.sender.toLowerCase() === session.user.email.toLowerCase();
  const unknown = h.code === "delivery_unknown";
  const n = h.recipients?.length ?? 0;
  const done = async (message: string) => {
    toast(message);
    setDlg(null);
    await q.refetch();
    void qc.invalidateQueries({ queryKey: ["/api/v1/mail-holds"] });
  };
  return (
    <div className="grid gap-5">
      <PageHeader title={t("ml.d.title", { sender: h.sender })} crumbs={[{ to: "/mail", label: t("ml.back") }]} actions={<><StateBadge state={h.state} />{h.round > 1 ? <Badge tone="caution">{t("ml.d.round", { n: h.round })}</Badge> : null}</>} />
      {open && unknown ? <Banner tone="caution" title={t("ml.unknown")}><p>{t("ml.unknownBody")}</p></Banner> : null}
      {open && h.copy_gone ? <Banner tone="caution" title={t("ml.gone")}><p>{t("ml.goneBody")}</p></Banner> : null}
      {open && own ? <Banner tone="info" title={t("ml.own")}><p>{t("ml.ownBody")}</p></Banner> : null}
      {!open && h.decided_by ? (
        <Banner tone="info" title={t("ml.d.decided", { what: t(`ml.state.${h.state}`), name: h.decided_by })}>
          {h.note ? <p>{h.note}</p> : null}
          <p>{t("ml.d.outcome")}: {h.outcome ? h.outcome : t("ml.d.outcomePending")}</p>
        </Banner>
      ) : null}
      {open ? (
        <div className="flex flex-wrap items-center gap-2">
          {can("mail.release") ? (
            <>
              <Button variant="primary" disabled={own} onClick={() => setDlg("release")}>{t("ml.release")}</Button>
              <Button variant="destructive-outline" onClick={() => setDlg("refuse")}>{t("ml.refuse")}</Button>
            </>
          ) : (
            <NeedsRole permission="mail.release" />
          )}
        </div>
      ) : null}
      <Card>
        <CardHeader title={t("ml.d.facts")} description={t("ml.d.never")} />
        <CardBody>
          <DefinitionList
            items={[
              { term: t("ml.d.sender"), detail: <span className="[overflow-wrap:anywhere]">{h.sender}</span> },
              { term: t("ml.d.recipients"), detail: <ul>{(h.recipients ?? []).map((r) => <li key={r.address} className="[overflow-wrap:anywhere]">{r.address} <Badge>{r.state}</Badge></li>)}</ul> },
              { term: t("ml.d.reason"), detail: codeWords(h.code) },
              { term: t("ml.d.classes"), detail: (h.classes ?? []).length ? (h.classes ?? []).map((c) => className(c)).join(", ") : "-" },
              { term: t("ml.d.tier"), detail: <TierBadge tier={h.max_tier} /> },
              { term: t("ml.d.rule"), detail: <Mono>{h.rule_id}</Mono> },
              { term: t("ml.d.decision"), detail: <Link to={`/gateway/decisions/${h.decision_id}`} className="break-all text-primary underline underline-offset-2">{h.decision_id}</Link> },
              { term: t("ml.d.held"), detail: <Time value={h.held_at} relativeToo /> },
              { term: t("ml.d.expires"), detail: <Time value={h.expires_at} relativeToo /> },
              { term: t("ml.d.size"), detail: formatBytes(h.bytes) },
              { term: t("ml.d.gateway"), detail: <Mono>{h.gateway}</Mono> },
              { term: t("ml.d.messageId"), detail: <Mono className="break-all">{h.message_id}</Mono> },
            ]}
          />
        </CardBody>
      </Card>
      {dlg ? <Decide hold={h} kind={dlg} recipients={tn("ml.more", n)} onClose={() => setDlg(null)} onDone={done} reload={() => { setDlg(null); void q.refetch(); }} /> : null}
    </div>
  );
}

function Decide({ hold, kind, recipients, onClose, onDone, reload }: { hold: Hold; kind: "release" | "refuse"; recipients: string; onClose: () => void; onDone: (m: string) => Promise<void>; reload: () => void }) {
  const [note, setNote] = useState("");
  return (
    <FormDialog
      title={t(`ml.${kind}.title`)}
      submitLabel={t(`ml.${kind}`)}
      destructive={kind === "refuse"}
      onClose={onClose}
      disabled={note.trim().length < 3}
      explain={(e) =>
        e instanceof ApiError && (e.code === "separation_of_duties" || e.code === "conflict") ? (
          <Banner tone="bad" actions={e.code === "conflict" ? <Button onClick={reload}>{t("ml.err.reload")}</Button> : undefined}>
            <p>{t(`ml.err.${e.code}`)}</p>
          </Banner>
        ) : null
      }
      onSubmit={async () => {
        await api.post(`/api/v1/mail-holds/${hold.id}/${kind}`, { note: note.trim() });
        await onDone(t(kind === "release" ? "ml.released" : "ml.refused"));
      }}
    >
      <p className="text-body">{t(`ml.${kind}.body`, { n: recipients })}</p>
      {kind === "release" && hold.code === "delivery_unknown" ? <Banner tone="caution"><p>{t("ml.unknownBody")}</p></Banner> : null}
      {hold.copy_gone ? <p className="text-data text-muted-foreground">{t("ml.goneBody")}</p> : null}
      <Field label={t("ml.note")} hint={t("ml.noteHint")}>{(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />}</Field>
    </FormDialog>
  );
}
