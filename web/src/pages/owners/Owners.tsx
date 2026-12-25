import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, Route, Routes } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, Time, type Column } from "@/components/data";
import { Banner, Denied, EmptyState, ErrorState, NeedsRole, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { PageHeader, Tabs } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input, Textarea } from "@/components/ui";
import { ApiError, api, type Schemas } from "@/lib/api";
import { invalidatePrefix, useList } from "@/lib/query";
import { t, type MessageKey } from "@/i18n";
import { ProposeOwnerDialog } from "./ProposeOwner";

export type Stewardship = Schemas["Stewardship"];

export function targetLink(x: { type: string; id: string }): string {
  return x.type === "source" ? `/sources/${x.id}` : x.type === "object" ? `/explore/objects/${x.id}` : x.type === "agent" ? "/gateway/agents" : x.type === "destination" ? "/gateway/destinations" : "";
}
export function TargetName({ s }: { s: Stewardship }) {
  const to = targetLink(s.target);
  return (
    <span className="min-w-40">
      {to ? (
        <Link to={to} className="font-medium text-primary underline-offset-2 hover:underline">
          {s.target.name || s.target.id}
        </Link>
      ) : <span className="font-medium">{s.target.name || s.target.id}</span>}
      <span className="block text-caption text-muted-foreground">{t(`ow.target.${s.target.type}`)}</span>
    </span>
  );
}

function refusal(e: unknown, reload: () => void) {
  if (!(e instanceof ApiError)) return null;
  if (e.code !== "personal_answer" && e.code !== "wrong_state") return null;
  return (
    <Banner tone="bad" actions={e.code === "wrong_state" ? <Button onClick={reload}>{t("ow.err.reload")}</Button> : undefined}>
      <p>{t(`ow.err.${e.code}`)}</p>
      {e.requestId ? <p className="text-caption text-muted-foreground">{t("state.requestId", { id: e.requestId })}</p> : null}
    </Banner>
  );
}

export function Owners() {
  const { can } = useSession();
  return (
    <div>
      <PageHeader title={t("ow.title")} intro={t("ow.intro")} />
      <Tabs
        label={t("ow.nav")}
        items={[
          { to: "/ownership", label: t("ow.tab.mine"), end: true },
          { to: "/ownership/others", label: t("ow.tab.others") },
          { to: "/ownership/unowned", label: t("ow.tab.unowned"), hidden: !can("inventory.read") },
        ]}
      />
      <Routes>
        <Route index element={<Mine />} />
        <Route path="others" element={<Others />} />
        <Route path="unowned" element={can("inventory.read") ? <Unowned /> : <Denied permission="inventory.read" />} />
      </Routes>
    </div>
  );
}

type Dlg = { kind: "accept" | "decline" | "step" | "withdraw"; s: Stewardship };

function Mine() {
  const qc = useQueryClient();
  const toast = useToast();
  const mine = useList<Stewardship>("/api/v1/stewardships", { user: "me" }, { refetchInterval: 30_000 });
  const [dlg, setDlg] = useState<Dlg | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const refresh = async () => {
    await invalidatePrefix(qc, "/api/v1/stewardships");
    await qc.invalidateQueries({ queryKey: ["owners-waiting"] });
  };
  const confirm = async (s: Stewardship) => {
    setConfirming(s.id);
    setErr(null);
    try {
      await api.post(`/api/v1/stewardships/${s.id}/confirm`);
      toast(t("ow.confirm.done"));
      await refresh();
    } catch (e) {
      setErr(e);
    } finally {
      setConfirming(null);
    }
  };
  if (mine.isPending) return <PageSkeleton />;
  if (mine.error && !mine.items.length) return <ErrorState error={mine.error} onRetry={() => mine.refetch()} />;
  const asked = mine.items.filter((s) => s.status === "proposed");
  const holds = mine.items.filter((s) => s.status === "accepted");
  const past = mine.items.filter((s) => s.status === "declined" || s.status === "ended");
  const holdCols: Column<Stewardship>[] = [
    { key: "what", header: t("ow.col.what"), sticky: true, cell: (s) => <TargetName s={s} /> },
    { key: "role", header: t("ow.col.role"), cell: (s) => <span>{t(`ow.role.${s.role}`)}</span> },
    { key: "confirm", header: t("ow.col.confirmBy"), hideBelow: "sm", cell: (s) => <span className="grid"><Time value={s.confirm_by} />{s.overdue ? <Badge tone="bad">{t("ow.late")}</Badge> : null}</span> },
    {
      key: "act",
      header: t("ow.col.action"),
      cell: (s) => (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" loading={confirming === s.id} onClick={() => void confirm(s)}>{t("ow.act.confirm")}</Button>
          <Button size="sm" onClick={() => setDlg({ kind: "step", s })}>{t("ow.act.stepDown")}</Button>
        </div>
      ),
    },
  ];
  return (
    <div className="grid gap-5">
      <Card>
        <CardHeader title={t("ow.mine.asked")} description={t("ow.mine.askedIntro")} />
        <CardBody className="p-0">
          {asked.length ? (
            <ul>
              {asked.map((s) => (
                <li key={s.id} className="grid gap-2 border-b border-border px-5 py-4 last:border-0">
                  <p className="flex flex-wrap items-center gap-2 text-body">
                    <TargetName s={s} /> <Badge>{t(`ow.role.${s.role}`)}</Badge> {s.overdue ? <Badge tone="bad">{t("ow.late")}</Badge> : null}
                  </p>
                  <p className="text-data text-muted-foreground">{t(`ow.roleHelp.${s.role}`)}</p>
                  {s.proposed_by ? <p className="text-data">{t("ow.askedBy", { name: s.proposed_by })}</p> : null}
                  {s.evidence ? <p className="text-data text-muted-foreground">{t("ow.col.why")}: {s.evidence}</p> : null}
                  {s.respond_by ? <p className="text-data">{t("ow.col.answerBy")}: <Time value={s.respond_by} relativeToo /></p> : null}
                  {!s.can_act ? <Banner tone="caution">{t("ow.noRights")}</Banner> : null}
                  <div className="flex flex-wrap gap-2">
                    <Button variant="primary" onClick={() => setDlg({ kind: "accept", s })}>{t("ow.act.accept")}</Button>
                    <Button onClick={() => setDlg({ kind: "decline", s })}>{t("ow.act.decline")}</Button>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="p-5 text-data text-muted-foreground">{t("ow.mine.askedNone")}</p>
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("ow.mine.holds")} description={t("ow.mine.holdsIntro")} />
        <CardBody className="p-0">
          {err ? <div className="p-4">{refusal(err, () => void refresh()) ?? <Banner tone="bad">{err instanceof ApiError ? err.detail : t("state.error")}</Banner>}</div> : null}
          <DataTable rows={holds} columns={holdCols} rowKey={(s) => s.id} caption={t("ow.mine.table")} empty={<EmptyState title={t("ow.mine.holdsNone")}>{t("ow.mine.holdsNoneBody")}</EmptyState>} footer={mine.hasNextPage ? <LoadMore count={mine.items.length} hasNext loading={mine.isFetchingNextPage} onMore={() => mine.fetchNextPage()} /> : null} />
        </CardBody>
      </Card>
      <Away />
      <Card>
        <CardHeader title={t("ow.mine.history")} />
        <CardBody className="p-0">
          {past.length ? (
            <ul>
              {past.map((s) => (
                <li key={s.id} className="flex flex-wrap items-center gap-2 border-b border-border px-5 py-3 text-data last:border-0">
                  <TargetName s={s} /> <Badge>{t(`ow.role.${s.role}`)}</Badge>
                  <Badge>{s.status === "ended" && s.end_reason ? t(`ow.end.${s.end_reason}`) : t(`ow.status.${s.status}`)}</Badge>
                  {s.note ? <span className="text-muted-foreground">{s.note}</span> : null}
                  <span className="ml-auto"><Time value={s.ended_at ?? s.answered_at} relativeToo /></span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="p-5 text-data text-muted-foreground">{t("ow.mine.historyNone")}</p>
          )}
        </CardBody>
      </Card>
      {dlg ? <AnswerDialog dlg={dlg} onClose={() => setDlg(null)} onDone={async (msg) => { toast(msg); setDlg(null); await refresh(); }} reload={() => { setDlg(null); void refresh(); }} /> : null}
    </div>
  );
}

export function AnswerDialog({ dlg, onClose, onDone, reload }: { dlg: Dlg; onClose: () => void; onDone: (msg: string) => Promise<void>; reload: () => void }) {
  const [note, setNote] = useState("");
  const { kind, s } = dlg;
  const what = s.target.name || s.target.id;
  const role = t(`ow.role.${s.role}`).toLowerCase();
  const needsNote = kind === "decline" || kind === "step" || kind === "withdraw";
  const title = t(`ow.${kind === "step" ? "step" : kind}.title` as MessageKey);
  const body = t(`ow.${kind === "step" ? "step" : kind}.body` as MessageKey, { role, what, name: s.user_name });
  return (
    <FormDialog
      title={title}
      submitLabel={kind === "accept" ? t("ow.act.accept") : kind === "decline" ? t("ow.act.decline") : kind === "step" ? t("ow.act.stepDown") : t("ow.act.withdraw")}
      destructive={kind !== "accept"}
      onClose={onClose}
      disabled={needsNote && note.trim().length < 3}
      explain={(e) => refusal(e, reload)}
      onSubmit={async () => {
        if (kind === "accept") await api.post(`/api/v1/stewardships/${s.id}/answer`, { accept: true, note: note.trim() });
        else if (kind === "decline") await api.post(`/api/v1/stewardships/${s.id}/answer`, { accept: false, note: note.trim() });
        else await api.post(`/api/v1/stewardships/${s.id}/end`, { note: note.trim() });
        await onDone(t(kind === "accept" ? "ow.accept.done" : kind === "decline" ? "ow.decline.done" : kind === "step" ? "ow.step.done" : "ow.withdraw.done"));
      }}
    >
      <p className="text-body">{body}</p>
      <Field label={kind === "decline" ? t("ow.decline.note") : kind === "accept" ? t("ow.accept.note") : t("ow.step.note")} optional={kind === "accept"}>
        {(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />}
      </Field>
    </FormDialog>
  );
}

function Away() {
  const toast = useToast();
  const { session, refresh } = useSession();
  const current = session?.user.away_until && new Date(session.user.away_until) > new Date() ? session.user.away_until : null;
  const [until, setUntil] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [past, setPast] = useState(false);
  const send = async (value: string | null) => {
    setBusy(true);
    setErr(null);
    try {
      await api.put("/api/v1/me/away", { until: value });
      toast(value ? t("ow.away.saved", { when: new Date(value).toLocaleDateString() }) : t("ow.away.cleared"));
      if (!value) setUntil("");
      await refresh();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card>
      <CardHeader title={t("ow.away.title")} description={t("ow.away.body")} />
      <CardBody className="grid gap-3">
        <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); if (until && !past) void send(new Date(`${until}T23:59:00`).toISOString()); }}>
          <Field label={t("ow.away.until")} error={past ? t("ow.away.past") : undefined}>{(p) => <Input {...p} type="date" value={until} onChange={(e) => { setUntil(e.target.value); setPast(e.target.value !== "" && new Date(`${e.target.value}T23:59:00`).getTime() <= Date.now()); }} />}</Field>
          <Button type="submit" variant="primary" loading={busy} disabled={!until || past}>{t("ow.away.save")}</Button>
          <Button loading={busy} onClick={() => void send(null)}>{t("ow.away.clear")}</Button>
        </form>
        <p className="text-data">{current ? t("ow.away.saved", { when: new Date(current).toLocaleDateString() }) : t("ow.away.notAway")}</p>
        {err ? <Banner tone="bad">{err instanceof ApiError ? err.detail : t("state.error")}</Banner> : null}
      </CardBody>
    </Card>
  );
}

function Others() {
  const { session } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const [late, setLate] = useState(false);
  const list = useList<Stewardship>("/api/v1/stewardships", { status: late ? "late" : "open" }, { refetchInterval: 30_000 });
  const [dlg, setDlg] = useState<Dlg | null>(null);
  const rows = list.items.filter((s) => s.user_id !== session?.user.id);
  const cols: Column<Stewardship>[] = [
    { key: "what", header: t("ow.col.what"), sticky: true, cell: (s) => <TargetName s={s} /> },
    { key: "role", header: t("ow.col.role"), cell: (s) => t(`ow.role.${s.role}`) },
    { key: "who", header: t("ow.col.person"), cell: (s) => s.user_name },
    { key: "by", header: t("ow.col.answerBy"), hideBelow: "sm", cell: (s) => <span className="grid"><Time value={s.respond_by} relativeToo />{s.overdue ? <Badge tone="bad">{t("ow.late")}</Badge> : null}</span> },
    { key: "act", header: t("ow.col.action"), cell: (s) => <Button size="sm" onClick={() => setDlg({ kind: "withdraw", s })}>{t("ow.act.withdraw")}</Button> },
  ];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("ow.others.intro")}</p>
      <Checkbox label={t("ow.others.filter")} checked={late} onChange={(e) => setLate(e.target.checked)} />
      <Card>
        <DataTable rows={rows} columns={cols} rowKey={(s) => s.id} caption={t("ow.others.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("ow.others.none")}>{t("ow.others.noneBody")}</EmptyState>} footer={list.hasNextPage ? <LoadMore count={list.items.length} hasNext loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} />
      </Card>
      {dlg ? <AnswerDialog dlg={dlg} onClose={() => setDlg(null)} onDone={async (m) => { toast(m); setDlg(null); await invalidatePrefix(qc, "/api/v1/stewardships"); }} reload={() => { setDlg(null); void invalidatePrefix(qc, "/api/v1/stewardships"); }} /> : null}
    </div>
  );
}

function Unowned() {
  const { can } = useSession();
  const list = useList<Schemas["UnownedObject"]>("/api/v1/stewardships/unowned", {});
  const [propose, setPropose] = useState<Schemas["UnownedObject"] | null>(null);
  const cols: Column<Schemas["UnownedObject"]>[] = [
    {
      key: "source",
      header: t("ow.target.source"),
      sticky: true,
      cell: (u) => (
        <div className="min-w-44">
          <Link to={`/sources/${u.source_id}`} className="font-medium text-primary underline-offset-2 hover:underline">{u.source_name}</Link>
          <p className="text-caption text-muted-foreground">{t("ow.unowned.counts", { sensitive: u.sensitive, restricted: u.restricted })}</p>
        </div>
      ),
    },
    {
      key: "reason",
      header: t("ow.unowned.reasonHelp"),
      cell: (u) => (
        <div>
          <Badge tone={u.reason === "never_asked" || u.reason === "late" || u.reason === "departed" ? "bad" : "caution"}>{t(`ow.unowned.reason.${u.reason}`)}</Badge>
          {u.asked ? <p className="mt-1 text-caption text-muted-foreground">{t("ow.unowned.last", { name: u.asked.user_name, role: t(`ow.role.${u.asked.role}`).toLowerCase() })}</p> : null}
        </div>
      ),
    },
    { key: "act", header: t("ow.col.action"), cell: (u) => (can("ownership.manage") ? <Button size="sm" variant="primary" onClick={() => setPropose(u)}>{t("ow.unowned.propose")}</Button> : <NeedsRole permission="ownership.manage" />) },
  ];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("ow.unowned.intro")}</p>
      <Card>
        <DataTable rows={list.items} columns={cols} rowKey={(u) => u.source_id} caption={t("ow.unowned.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("ow.unowned.none")}>{t("ow.unowned.noneBody")}</EmptyState>} footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} />
      </Card>
      {propose ? <ProposeOwnerDialog target={{ type: "source", id: propose.source_id, name: propose.source_name }} onClose={() => setPropose(null)} /> : null}
    </div>
  );
}
