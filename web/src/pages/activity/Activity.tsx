import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Plus } from "lucide-react";
import { Link, Route, Routes } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, labelFor, LoadMore, Time, type Column } from "@/components/data";
import { ConfirmDialog, Dialog } from "@/components/Dialog";
import { useUrlFilters } from "@/components/filters";
import { Banner, Denied, EmptyState, ErrorState, InlineError, NeedsRole, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { OneTimeSecret } from "@/components/OneTimeSecret";
import { PageHeader, Tabs } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input, Select } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { gapsOf, timeline, type Entry } from "@/lib/activity";
import { formatBytes, formatNumber, formatTime } from "@/lib/format";
import { useGet, useList } from "@/lib/query";
import { t, tn, type MessageKey } from "@/i18n";

type Answer = Schemas["Answer"];
type Feed = Schemas["Feed"];
const actions = ["read", "write", "delete", "share", "admin", "list"] as const;
const outcomes = ["success", "denied", "unknown"] as const;
const reasonWords = (r: string) => labelFor("ac.why", r);
const actionWord = (a: string) => (actions.includes(a as "read") ? t(`ac.action.${a as "read"}`) : a);

export function Activity() {
  const { can } = useSession();
  if (!can("activity.read")) return <Denied permission="activity.read" />;
  return (
    <div>
      <PageHeader title={t("ac.title")} intro={t("ac.intro")} />
      <Tabs label={t("ac.nav")} items={[{ to: "/activity", label: t("ac.tab.timeline"), end: true }, { to: "/activity/alerts", label: t("ac.tab.alerts") }, { to: "/activity/feeds", label: t("ac.tab.feeds"), hidden: !can("sources.read") }, { to: "/activity/settings", label: t("ac.tab.settings"), hidden: !can("activity.manage") }]} />
      <Routes>
        <Route index element={<Timeline />} />
        <Route path="alerts" element={<Alerts />} />
        <Route path="feeds" element={<Feeds />} />
        <Route path="settings" element={<SettingsForm />} />
      </Routes>
    </div>
  );
}

function Timeline() {
  const { can } = useSession();
  const f = useUrlFilters(["object_id", "principal_id", "identity_id", "source_id", "actor", "action", "outcome", "gateway"] as const);
  const gateway = f.values.gateway === "true";
  const query = { object_id: f.values.object_id, principal_id: f.values.principal_id, identity_id: f.values.identity_id, source_id: f.values.source_id, actor: f.values.actor, action: f.values.action, outcome: f.values.outcome };
  const path = gateway ? "/api/v1/activity/gateway" : "/api/v1/activity";
  const q = useInfiniteQuery({
    queryKey: [path, query],
    queryFn: ({ pageParam, signal }) => api.get<Answer>(path, { ...query, limit: 50, after: pageParam || undefined }, signal),
    initialPageParam: "",
    getNextPageParam: (last) => last.next || undefined,
  });
  const sources = useGet<Page<Schemas["Source"]>>(can("sources.read") ? "/api/v1/sources" : null, { limit: 200 });
  const entries = q.data?.pages.flatMap((p) => p.items) ?? [];
  const coverage = q.data?.pages[0]?.coverage ?? [];
  const notes = q.data?.pages[0]?.notes ?? [];
  const gaps = gapsOf(coverage);
  const rows = timeline(entries, gaps, !!q.hasNextPage);
  const about = f.values.object_id ? "ac.showingObject" : f.values.principal_id ? "ac.showingPrincipal" : f.values.identity_id ? "ac.showingIdentity" : null;
  return (
    <div className="grid gap-4">
      {about ? <Banner tone="info" actions={<Button size="sm" onClick={() => f.set({ object_id: "", principal_id: "", identity_id: "" })}>{t("ac.showAll")}</Button>}>{t(about)}</Banner> : null}
      <Card>
        <form role="search" className="grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-4" onSubmit={(e) => e.preventDefault()}>
          {can("sources.read") ? <Field label={t("ac.filter.source")}>{(p) => <Select {...p} value={f.values.source_id} onChange={(e) => f.set({ source_id: e.target.value })}><option value="">{t("filter.any")}</option>{(sources.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</Select>}</Field> : null}
          <Field label={t("ac.filter.action")}>{(p) => <Select {...p} value={f.values.action} onChange={(e) => f.set({ action: e.target.value })}><option value="">{t("filter.any")}</option>{actions.map((a) => <option key={a} value={a}>{t(`ac.action.${a}`)}</option>)}</Select>}</Field>
          <Field label={t("ac.filter.outcome")}>{(p) => <Select {...p} value={f.values.outcome} onChange={(e) => f.set({ outcome: e.target.value })}><option value="">{t("filter.any")}</option>{outcomes.map((a) => <option key={a} value={a}>{t(`ac.outcome.${a}`)}</option>)}</Select>}</Field>
          <Field label={t("ac.filter.actor")}>{(p) => <Input {...p} value={f.values.actor} onChange={(e) => f.set({ actor: e.target.value })} />}</Field>
          <Checkbox className="sm:col-span-2" label={t("ac.filter.gateway")} checked={gateway} onChange={(e) => f.set({ gateway: e.target.checked ? "true" : "" })} />
        </form>
      </Card>
      <Coverage coverage={coverage} notes={notes} ready={!!q.data} />
      {q.isPending ? <PageSkeleton /> : q.error && !entries.length ? <ErrorState error={q.error} onRetry={() => q.refetch()} /> : (
        <Card>
          {!rows.length ? (
            <EmptyState title={t("ac.empty")}>{coverage.length && !gaps.length ? t("ac.emptyCovered") : t("ac.emptyGaps")}</EmptyState>
          ) : (
            <ol aria-label={t("ac.table")}>
              {rows.map((r) =>
                r.kind === "gap" ? (
                  <li key={`g${r.gap.from}${r.gap.source}${r.gap.feed_id ?? ""}`} className="border-b border-border bg-caution/10 px-5 py-3 text-data">
                    <p className="font-medium">{t("ac.gap", { from: formatTime(r.gap.from), to: formatTime(r.gap.to) })} · {r.gap.source}</p>
                    <p className="text-muted-foreground">{t("ac.gapReason", { reason: reasonWords(r.gap.reason) })}</p>
                  </li>
                ) : (
                  <Line key={r.entry.id} e={r.entry} />
                ),
              )}
            </ol>
          )}
          {q.hasNextPage ? <div className="border-t border-border p-3"><Button size="sm" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>{t("ac.more")}</Button></div> : null}
        </Card>
      )}
    </div>
  );
}

function Line({ e }: { e: Entry }) {
  const amount = [e.volume ? (e.unit === "bytes" ? formatBytes(e.volume) : `${formatNumber(e.volume)} ${e.unit ?? ""}`) : "", e.address, e.client].filter(Boolean).join(" · ");
  return (
    <li className="grid gap-1 border-b border-border px-5 py-3 text-data last:border-0">
      <p className="flex flex-wrap items-center gap-2 text-body">
        {e.principal_id ? <Link to={`/activity?principal_id=${e.principal_id}`} className="font-medium text-primary underline-offset-2 [overflow-wrap:anywhere] hover:underline">{e.actor}</Link> : <span className="font-medium [overflow-wrap:anywhere]">{e.actor}</span>}
        <span>{actionWord(e.action)}</span>
        {e.object_id ? <Link to={`/explore/objects/${e.object_id}`} className="text-primary underline-offset-2 [overflow-wrap:anywhere] hover:underline">{e.object}</Link> : <span className="[overflow-wrap:anywhere]">{e.object ?? e.destination}</span>}
        {!e.actor_resolved ? <Badge tone="caution">{t("ac.unresolved")}</Badge> : null}
        {e.outcome !== "success" ? <Badge tone={e.outcome === "denied" ? "bad" : "neutral"}>{t(`ac.outcome.${e.outcome as "denied"}`)}</Badge> : null}
        {e.transferred ? <Badge tone="caution">{t("ac.left")}</Badge> : null}
        {e.origin === "gateway" ? <Badge>{t("ac.viaGateway")}</Badge> : null}
      </p>
      <p className="text-caption text-muted-foreground"><Time value={e.at} />{amount ? ` · ${amount}` : ""}</p>
    </li>
  );
}

function Coverage({ coverage, notes, ready }: { coverage: Schemas["Coverage"][]; notes: string[]; ready: boolean }) {
  if (!ready) return null;
  return (
    <Card>
      <CardHeader title={t("ac.coverage")} description={t("ac.coverageNote")} />
      <CardBody className="grid gap-3 text-data">
        {!coverage.length ? <p>{t("ac.coverageNone")}</p> : null}
        {coverage.map((c) => (
          <div key={c.source_id} className="grid gap-1">
            <p className={c.uncovered.length ? "font-medium text-caution" : "font-medium"}>{c.uncovered.length ? tn("ac.uncovered", c.uncovered.length, { source: c.source_name }) : t("ac.covered", { source: c.source_name })}</p>
            <ul className="grid gap-0.5 pl-3 text-muted-foreground">
              {c.feeds.map((x) => (
                <li key={x.id}>{x.name}: {t(`ac.feed.state.${x.state as "ok"}`)}. {x.known_through ? t("ac.known", { from: formatTime(x.known_from), through: formatTime(x.known_through) }) : t("ac.knownNever")}. {x.limits}</li>
              ))}
            </ul>
          </div>
        ))}
        {notes.map((n) => <p key={n} className="text-muted-foreground">{n}</p>)}
      </CardBody>
    </Card>
  );
}

function Alerts() {
  const list = useList<Schemas["AlertRecord"]>("/api/v1/activity/alerts", {}, { refetchInterval: 30_000 });
  if (list.isPending) return <PageSkeleton />;
  if (list.error && !list.items.length) return <ErrorState error={list.error} onRetry={() => list.refetch()} />;
  if (!list.items.length) return <Card><EmptyState title={t("ac.alerts.empty")}>{t("ac.alerts.emptyBody")}</EmptyState></Card>;
  return (
    <div className="grid gap-4">
      {list.items.map((a) => {
        const x = a.facts.affected;
        return (
          <Card key={a.id}>
            <CardHeader title={a.title} description={`${a.actor} · ${formatTime(a.at)}`} actions={<Badge tone={a.severity === "critical" || a.severity === "high" ? "bad" : "caution"}>{t(`severity.${a.severity as "high"}`)}</Badge>} />
            <CardBody className="grid gap-3 text-data">
              {(a.facts.numbers ?? []).length ? <div><h3 className="font-semibold">{t("ac.alerts.numbers")}</h3><ul>{(a.facts.numbers ?? []).map((n) => <li key={n.name}>{n.name}: {formatNumber(n.value)} {n.unit ?? ""}</li>)}</ul></div> : null}
              <p><span className="font-semibold">{t("ac.alerts.normal")}: </span>{a.facts.normal}</p>
              <p><span className="font-semibold">{t("ac.alerts.quiet")}: </span>{a.facts.quiet}</p>
              {x ? <p>{x.possible_objects !== undefined ? t("ac.alerts.affected", { observed: x.observed_objects, transferred: x.transferred_objects, possible: x.possible_objects }) : t("ac.alerts.affectedNoPossible", { observed: x.observed_objects, transferred: x.transferred_objects })}</p> : null}
              {a.facts.unknown?.length ? <Banner tone="caution" title={t("ac.alerts.unknown")}><ul className="list-disc pl-5">{a.facts.unknown.map((u) => <li key={u}>{u}</li>)}</ul></Banner> : null}
              <p className="flex flex-wrap gap-3">
                {a.case_id ? <Link to={`/cases/${a.case_id}`} className="text-primary underline underline-offset-2">{t("ac.alerts.case")}</Link> : null}
                {a.principal_id ? <Link to={`/activity?principal_id=${a.principal_id}`} className="text-primary underline underline-offset-2">{t("ac.alerts.timeline")}</Link> : null}
              </p>
            </CardBody>
          </Card>
        );
      })}
      {list.hasNextPage ? <LoadMore count={list.items.length} hasNext loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
    </div>
  );
}

const feedKinds = ["postgres_csvlog", "postgres_jsonlog", "postgres_statements", "mysql_json", "mariadb_audit", "s3_access_log", "cloudtrail", "import_datactl", "import_ocsf", "push_datactl", "push_ocsf"] as const;

function Feeds() {
  const { can } = useSession();
  const f = useUrlFilters(["source_id"] as const);
  const sources = useGet<Page<Schemas["Source"]>>(can("sources.read") ? "/api/v1/sources" : null, { limit: 200 });
  const source = f.values.source_id || sources.data?.items[0]?.id || "";
  return (
    <div className="grid gap-4">
      <Field label={t("ac.feeds.source")} className="max-w-sm">{(p) => <Select {...p} value={source} onChange={(e) => f.set({ source_id: e.target.value })}>{(sources.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</Select>}</Field>
      {source ? <SourceFeeds key={source} source={source} /> : <p className="text-data text-muted-foreground">{t("ac.feeds.pick")}</p>}
    </div>
  );
}

function SourceFeeds({ source }: { source: string }) {
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const manage = can("sources.manage");
  const list = useGet<Page<Feed>>(`/api/v1/sources/${source}/activity-feeds`, undefined, { refetchInterval: 8000 });
  const [form, setForm] = useState<{ feed?: Feed } | null>(null);
  const [gaps, setGaps] = useState<Feed | null>(null);
  const [del, setDel] = useState<Feed | null>(null);
  const [secret, setSecret] = useState<{ name: string; value: string } | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: [`/api/v1/sources/${source}/activity-feeds`] });
  const collect = async (x: Feed) => {
    setErr(null);
    try {
      await api.post(`/api/v1/activity-feeds/${x.id}/collect`);
      toast(t("ac.feed.collecting"));
      await refresh();
    } catch (e) {
      setErr(e);
    }
  };
  const cols: Column<Feed>[] = [
    { key: "name", header: t("ac.feed.name"), sticky: true, cell: (x) => <div className="min-w-32"><span className="font-medium">{x.name}</span><p className="text-caption text-muted-foreground">{labelFor("ac.kind", x.kind)}</p></div> },
    { key: "state", header: t("ac.col.did"), cell: (x) => <div className="max-w-xs"><Badge tone={x.state === "ok" ? "good" : x.state === "blind" ? "bad" : x.state === "quiet" ? "caution" : "neutral"}>{t(`ac.feed.state.${x.state}`)}</Badge>{x.state === "quiet" ? <p className="mt-1 text-caption text-muted-foreground">{t("ac.feed.quietHelp")}</p> : null}{x.detail ? <p className="mt-1 text-caption text-muted-foreground">{x.detail}</p> : null}</div> },
    { key: "known", header: t("ac.col.when"), hideBelow: "md", cell: (x) => (x.known_through ? <span className="text-data"><Time value={x.known_through} relativeToo /></span> : t("ac.knownNever")) },
    { key: "act", header: t("ow.col.action"), cell: (x) => <span className="flex flex-wrap gap-2">{manage ? <Button size="sm" onClick={() => void collect(x)}>{t("ac.feed.read")}</Button> : null}<Button size="sm" onClick={() => setGaps(x)}>{t("ac.feed.gaps")}</Button>{manage ? <><Button size="sm" onClick={() => setForm({ feed: x })}>{t("ac.feed.edit")}</Button><Button size="sm" variant="destructive-outline" onClick={() => setDel(x)}>{t("ac.feed.delete")}</Button></> : null}</span> },
  ];
  return (
    <div className="grid gap-4">
      {manage ? <div><Button variant="primary" onClick={() => setForm({})}><Plus className="size-4" aria-hidden />{t("ac.feeds.add")}</Button></div> : <NeedsRole permission="sources.manage" />}
      <InlineError error={err} />
      <Card><DataTable rows={list.data?.items ?? []} columns={cols} rowKey={(x) => x.id} caption={t("ac.feeds.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("ac.feeds.empty")}>{t("ac.feeds.emptyBody")}</EmptyState>} /></Card>
      <Windows source={source} />
      {form ? <FeedForm source={source} feed={form.feed} onClose={() => setForm(null)} onDone={async (s) => { setForm(null); toast(t("ac.feed.saved")); if (s) setSecret(s); await refresh(); }} /> : null}
      {gaps ? <GapsDialog feed={gaps} onClose={() => setGaps(null)} /> : null}
      {del ? <ConfirmDialog open title={t("ac.feed.deleteTitle", { name: del.name })} body={t("ac.feed.deleteBody")} confirmLabel={t("ac.feed.delete")} destructive onClose={() => setDel(null)} onConfirm={async () => { try { await api.del(`/api/v1/activity-feeds/${del.id}`); } catch (e) { setErr(e); } setDel(null); await refresh(); }} /> : null}
      <OneTimeSecret open={!!secret} title={t("ac.feed.secret.title")} body={t("ac.feed.secret.body")} label={t("ac.feed.secret.label", { name: secret?.name ?? "" })} value={secret?.value ?? ""} onDone={() => setSecret(null)} />
    </div>
  );
}

function GapsDialog({ feed, onClose }: { feed: Feed; onClose: () => void }) {
  const q = useGet<Schemas["GapsOut"]>(`/api/v1/activity-feeds/${feed.id}/gaps`);
  return (
    <Dialog open onClose={onClose} wide title={t("ac.feed.gapsTitle", { name: feed.name })} footer={<Button onClick={onClose}>{t("action.close")}</Button>}>
      {q.error ? <InlineError error={q.error} /> : null}
      {q.data && !q.data.items.length ? <p className="text-data">{t("ac.feed.gapsNone")}</p> : null}
      <ul className="grid gap-2 text-data">{(q.data?.items ?? []).map((g) => <li key={g.id}>{t("ac.feed.gapLine", { from: formatTime(g.from), to: formatTime(g.to), reason: reasonWords(g.reason), count: g.count })} {g.detail} {g.lost ? <Badge tone="bad">{t("ac.feed.lost")}</Badge> : null}</li>)}</ul>
    </Dialog>
  );
}

function FeedForm({ source, feed, onClose, onDone }: { source: string; feed?: Feed; onClose: () => void; onDone: (secret?: { name: string; value: string }) => Promise<void> }) {
  const { can } = useSession();
  const [name, setName] = useState(feed?.name ?? "");
  const [kind, setKind] = useState(feed?.kind ?? "postgres_csvlog");
  const s = feed?.settings;
  const [folder, setFolder] = useState(s?.folder ?? "");
  const [bucket, setBucket] = useState(s?.bucket ?? "");
  const [prefix, setPrefix] = useState(s?.prefix ?? "");
  const [pattern, setPattern] = useState(s?.pattern ?? "");
  const [zone, setZone] = useState(s?.time_zone ?? "");
  const [quiet, setQuiet] = useState(s?.quiet_after_hours ? String(s.quiet_after_hours) : "");
  const [sender, setSender] = useState(feed?.sender_id ?? "");
  const [enabled, setEnabled] = useState(feed?.enabled ?? true);
  const push = kind.startsWith("push_");
  const s3 = kind === "s3_access_log" || kind === "cloudtrail";
  const folderKind = !push && !s3 && kind !== "postgres_statements";
  const services = useGet<Page<Schemas["ServiceIdentity"]>>(push && can("services.read") ? "/api/v1/services" : null);
  return (
    <FormDialog wide title={t("ac.feeds.add")} submitLabel={t("action.save")} onClose={onClose} disabled={!name.trim() || (push && !sender)} onSubmit={async () => {
      const settings: Schemas["FeedSettings"] = { ...(folderKind && folder.trim() ? { folder: folder.trim() } : {}), ...(s3 ? { ...(bucket.trim() ? { bucket: bucket.trim() } : {}), ...(prefix.trim() ? { prefix: prefix.trim() } : {}) } : {}), ...(folderKind && pattern.trim() ? { pattern: pattern.trim() } : {}), ...(zone.trim() ? { time_zone: zone.trim() } : {}), ...(quiet ? { quiet_after_hours: Number(quiet) } : {}) };
      const body = { name: name.trim(), kind, enabled, settings, ...(push ? { sender_id: sender } : {}) };
      const out = feed ? await api.put<Feed>(`/api/v1/activity-feeds/${feed.id}`, body) : await api.post<Feed>(`/api/v1/sources/${source}/activity-feeds`, body);
      await onDone(out.secret ? { name: out.name, value: out.secret } : undefined);
    }}>
      <Field label={t("ac.feed.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
      <Field label={t("ac.feed.kind")}>{(p) => <Select {...p} value={kind} disabled={!!feed} onChange={(e) => setKind(e.target.value)}>{feedKinds.map((k) => <option key={k} value={k}>{t(`ac.kind.${k}`)}</option>)}</Select>}</Field>
      {folderKind ? <><Field label={t("ac.feed.folder")} hint={t("ac.feed.folderHint")}>{(p) => <Input {...p} value={folder} onChange={(e) => setFolder(e.target.value)} />}</Field><Field label={t("ac.feed.pattern")} optional>{(p) => <Input {...p} value={pattern} onChange={(e) => setPattern(e.target.value)} />}</Field></> : null}
      {s3 ? <><Field label={t("ac.feed.bucket")}>{(p) => <Input {...p} value={bucket} onChange={(e) => setBucket(e.target.value)} />}</Field><Field label={t("ac.feed.prefix")} optional>{(p) => <Input {...p} value={prefix} onChange={(e) => setPrefix(e.target.value)} />}</Field></> : null}
      {push ? <Field label={t("ac.feed.sender")}>{(p) => <Select {...p} value={sender} onChange={(e) => setSender(e.target.value)}><option value="" />{(services.data?.items ?? []).filter((x) => x.kind === "integration").map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</Select>}</Field> : null}
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={t("ac.feed.zone")} optional>{(p) => <Input {...p} value={zone} onChange={(e) => setZone(e.target.value)} />}</Field>
        <Field label={t("ac.feed.quietAfter")} optional>{(p) => <Input {...p} type="number" min={1} value={quiet} onChange={(e) => setQuiet(e.target.value)} />}</Field>
      </div>
      <Checkbox label={t("ac.feed.enabled")} checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
    </FormDialog>
  );
}

const dayNames = ["", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

function Windows({ source }: { source: string }) {
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const q = useGet<Schemas["WindowsOut"]>(`/api/v1/sources/${source}/activity-windows`);
  const [adding, setAdding] = useState(false);
  const [days, setDays] = useState<number[]>([1, 2, 3, 4, 5]);
  const [from, setFrom] = useState("01:00");
  const [to, setTo] = useState("03:00");
  const [zone, setZone] = useState("UTC");
  const [reason, setReason] = useState("");
  const refresh = () => qc.invalidateQueries({ queryKey: [`/api/v1/sources/${source}/activity-windows`] });
  return (
    <Card>
      <CardHeader title={t("ac.windows.title")} description={t("ac.windows.help")} actions={can("activity.manage") ? <Button size="sm" onClick={() => setAdding(true)}>{t("ac.windows.add")}</Button> : undefined} />
      <CardBody className="grid gap-2 text-data">
        {q.data?.items.length ? q.data.items.map((w) => (
          <div key={w.id} className="flex flex-wrap items-center justify-between gap-2">
            <p>{t("ac.windows.line", { days: (w.days ?? []).map((d) => dayNames[Number(d)]).join(", "), from: w.from, to: w.to, zone: w.time_zone, reason: w.reason })}</p>
            {can("activity.manage") ? <Button size="sm" variant="destructive-outline" aria-label={`${t("action.remove")} ${w.reason}`} onClick={async () => { await api.del(`/api/v1/activity-windows/${w.id}`); await refresh(); }}>{t("action.remove")}</Button> : null}
          </div>
        )) : <p className="text-muted-foreground">{t("ac.windows.empty")}</p>}
      </CardBody>
      {adding ? (
        <FormDialog title={t("ac.windows.add")} submitLabel={t("ac.windows.add")} onClose={() => setAdding(false)} disabled={!days.length || reason.trim().length < 3} onSubmit={async () => {
          await api.post(`/api/v1/sources/${source}/activity-windows`, { days, from, to, time_zone: zone.trim(), reason: reason.trim() });
          toast(t("ac.windows.saved"));
          setAdding(false);
          await refresh();
        }}>
          <fieldset className="flex flex-wrap gap-4"><legend className="text-data font-medium">{t("ac.windows.days")}</legend>{[1, 2, 3, 4, 5, 6, 7].map((d) => <Checkbox key={d} label={dayNames[d]} checked={days.includes(d)} onChange={(e) => setDays(e.target.checked ? [...days, d] : days.filter((x) => x !== d))} />)}</fieldset>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label={t("ac.windows.from")}>{(p) => <Input {...p} type="time" value={from} onChange={(e) => setFrom(e.target.value)} />}</Field>
            <Field label={t("ac.windows.to")}>{(p) => <Input {...p} type="time" value={to} onChange={(e) => setTo(e.target.value)} />}</Field>
            <Field label={t("ac.windows.zone")}>{(p) => <Input {...p} value={zone} onChange={(e) => setZone(e.target.value)} />}</Field>
          </div>
          <Field label={t("ac.windows.reason")}>{(p) => <Input {...p} value={reason} onChange={(e) => setReason(e.target.value)} />}</Field>
        </FormDialog>
      ) : null}
    </Card>
  );
}

const settingKeys = ["baseline_days", "min_history_days", "dormant_days", "bulk_rows", "bulk_bytes", "bulk_factor", "bulk_rows_floor", "bulk_bytes_floor", "denied_per_hour", "sharing_per_hour", "deletes_per_hour", "rows_deleted_per_hour", "retention_days", "decision_retention_days"] as const;

function SettingsForm() {
  const { can } = useSession();
  const q = useGet<Schemas["Settings"]>(can("activity.manage") ? "/api/v1/activity/settings" : null);
  if (!can("activity.manage")) return <Denied permission="activity.manage" />;
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  return <SettingsFields key={JSON.stringify(q.data)} initial={q.data} />;
}

function SettingsFields({ initial }: { initial: Schemas["Settings"] }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [v, setV] = useState<Record<string, string>>(() => Object.fromEntries(settingKeys.map((k) => [k, String(initial[k])])));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const save = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.put("/api/v1/activity/settings", Object.fromEntries(settingKeys.map((k) => [k, Number(v[k])])));
      toast(t("ac.set.saved"));
      await qc.invalidateQueries({ queryKey: ["/api/v1/activity/settings"] });
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card>
      <CardBody className="grid gap-4">
        <p className="text-body text-muted-foreground">{t("ac.set.intro")}</p>
        <div className="grid gap-3 sm:grid-cols-2">
          {settingKeys.map((k) => <Field key={k} label={t(`ac.set.${k}` as MessageKey)}>{(p) => <Input {...p} type="number" min={0} value={v[k]} onChange={(e) => setV({ ...v, [k]: e.target.value })} />}</Field>)}
        </div>
        <InlineError error={err} />
        <div><Button variant="primary" loading={busy} onClick={() => void save()}>{t("ac.set.save")}</Button></div>
      </CardBody>
    </Card>
  );
}
