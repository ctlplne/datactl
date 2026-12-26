import { useState } from "react";
import { Plus } from "lucide-react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, DefinitionList, LoadMore, Time, TierBadge, type Column } from "@/components/data";
import { ConfirmDialog } from "@/components/Dialog";
import { useUrlFilters } from "@/components/filters";
import { Banner, EmptyState, ErrorState, InlineError, NeedsRole, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { PageHeader } from "@/components/page";
import { SealedName } from "@/components/SealedName";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input, Select } from "@/components/ui";
import { api, type Schemas } from "@/lib/api";
import { endOfLocalDay, formatTime, localDay as day } from "@/lib/format";
import { useGet, useList } from "@/lib/query";
import { t, tn } from "@/i18n";

type Campaign = Schemas["AccessReview"];
type Item = Schemas["AccessReviewItem"];
const countKeys = ["open", "keep", "remove", "gone", "result.removed", "result.still_there", "result.not_verified", "blocked", "no_reviewer"] as const;
const counts = (c: Campaign) => c.counts as Record<string, number>;
const decided = (c: Campaign) => (counts(c).keep ?? 0) + (counts(c).remove ?? 0);

function StateBadge({ state }: { state: Campaign["state"] }) {
  return <Badge tone={state === "open" ? "info" : state === "failed" ? "bad" : state === "building" ? "caution" : "neutral"}>{t(`rv.state.${state}`)}</Badge>;
}

export function CampaignList() {
  const { can } = useSession();
  const list = useList<Campaign>("/api/v1/reviews", {}, { refetchInterval: 8000 });
  const [creating, setCreating] = useState(false);
  const cols: Column<Campaign>[] = [
    { key: "name", header: t("rv.col.name"), sticky: true, cell: (c) => <Link to={`/reviews/campaigns/${c.id}`} className="font-medium text-primary underline-offset-2 hover:underline">{c.name}</Link> },
    { key: "state", header: t("rv.col.state"), cell: (c) => <StateBadge state={c.state} /> },
    { key: "progress", header: t("rv.col.progress"), cell: (c) => t("rv.c.progress", { decided: decided(c), items: c.items }) },
    { key: "deadline", header: t("rv.col.deadline"), hideBelow: "sm", cell: (c) => <Time value={c.deadline} /> },
  ];
  return (
    <div className="grid gap-4">
      {can("reviews.manage") ? <div><Button variant="primary" onClick={() => setCreating(true)}><Plus className="size-4" aria-hidden />{t("rv.new")}</Button></div> : <NeedsRole permission="reviews.manage" />}
      <Card>
        <DataTable rows={list.items} columns={cols} rowKey={(c) => c.id} caption={t("rv.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("rv.empty")}>{t("rv.emptyBody")}</EmptyState>} footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} />
      </Card>
      {creating ? <NewCampaign onClose={() => setCreating(false)} /> : null}
    </div>
  );
}

function NewCampaign({ onClose }: { onClose: () => void }) {
  const { can } = useSession();
  const toast = useToast();
  const nav = useNavigate();
  const sources = useList<Schemas["Source"]>(can("sources.read") ? "/api/v1/sources" : null);
  const directory = can("users.read");
  const users = useList<Schemas["User"]>(directory ? "/api/v1/users" : null);
  const [name, setName] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [tiers, setTiers] = useState<string[]>([]);
  const [outside, setOutside] = useState(false);
  const [unused, setUnused] = useState("");
  const [fallback, setFallback] = useState("");
  const [deadline, setDeadline] = useState(day(14));
  const [reminder, setReminder] = useState("72");
  const validDays = unused === "" || (Number.isInteger(Number(unused)) && Number(unused) >= 1 && Number(unused) <= 365);
  const validReminder = Number.isInteger(Number(reminder)) && Number(reminder) >= 1 && Number(reminder) <= 720;
  const validReviewer = directory ? users.isSuccess && users.items.some((u) => u.status === "active" && u.id === fallback) : !!fallback.trim();
  const valid = name.trim().length >= 3 && validReviewer && deadline > day(0) && deadline <= day(365) &&
    Date.parse(endOfLocalDay(deadline)) <= new Date().setFullYear(new Date().getFullYear() + 1) &&
    validDays && validReminder && picked.length <= 100 && (!can("sources.read") || sources.isSuccess);
  const toggle = (list: string[], set: (v: string[]) => void, v: string, on: boolean) => set(on ? [...list, v] : list.filter((x) => x !== v));
  return (
    <FormDialog wide title={t("rv.new")} submitLabel={t("rv.new")} onClose={onClose} disabled={!valid} onSubmit={async () => {
      const out = await api.post<Campaign>("/api/v1/reviews", { name: name.trim(), fallback_user_id: fallback.trim(), deadline: endOfLocalDay(deadline), reminder_hours: Number(reminder), scope: { ...(picked.length ? { source_ids: picked } : {}), ...(tiers.length ? { tiers } : {}), ...(outside ? { outside_only: true } : {}), ...(unused ? { unused_days: Number(unused) } : {}) } });
      toast(t("rv.new.done"));
      nav(`/reviews/campaigns/${out.id}`);
    }}>
      <Field label={t("rv.new.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}</Field>
      {sources.error ? <ErrorState error={sources.error} onRetry={() => sources.refetch()} compact /> : null}
      {sources.items.length ? (
        <fieldset className="grid gap-1.5"><legend className="text-data font-medium">{t("rv.new.sources")}</legend><p className="text-caption text-muted-foreground">{t("rv.new.sourcesHint")}</p>{sources.items.map((s) => <Checkbox key={s.id} label={s.name} disabled={picked.length >= 100 && !picked.includes(s.id)} checked={picked.includes(s.id)} onChange={(e) => toggle(picked, setPicked, s.id, e.target.checked)} />)}</fieldset>
      ) : null}
      {sources.hasNextPage ? <LoadMore count={sources.items.length} hasNext loading={sources.isFetchingNextPage} onMore={() => sources.fetchNextPage()} /> : null}
      <fieldset className="grid gap-1.5"><legend className="text-data font-medium">{t("rv.new.tiers")}</legend><p className="text-caption text-muted-foreground">{t("rv.new.tiersHint")}</p>{(["restricted", "confidential", "internal", "public"] as const).map((k) => <Checkbox key={k} label={t(`tier.${k}`)} checked={tiers.includes(k)} onChange={(e) => toggle(tiers, setTiers, k, e.target.checked)} />)}</fieldset>
      <Checkbox label={t("rv.new.outside")} checked={outside} onChange={(e) => setOutside(e.target.checked)} />
      <Field label={t("rv.new.unused")} hint={t("rv.new.unusedHint")} optional>{(p) => <Input {...p} type="number" min={1} max={365} value={unused} onChange={(e) => setUnused(e.target.value)} />}</Field>
      {users.error ? <ErrorState error={users.error} onRetry={() => users.refetch()} compact /> : null}
      {directory ? (
        <Field label={t("rv.new.fallback")} hint={t("rv.new.fallbackHint")}>{(p) => (
          <Select {...p} value={fallback} disabled={!users.isSuccess} aria-busy={users.isPending} onChange={(e) => setFallback(e.target.value)}>
            <option value="">{users.isPending ? t("app.loading") : ""}</option>
            {users.items.filter((u) => u.status === "active").map((u) => <option key={u.id} value={u.id}>{u.name} ({u.email})</option>)}
          </Select>
        )}</Field>
      ) : (
        <Field label={t("rv.new.fallbackId")} hint={t("rv.new.fallbackHint")}>{(p) => <Input {...p} value={fallback} onChange={(e) => setFallback(e.target.value)} />}</Field>
      )}
      {users.hasNextPage ? <LoadMore count={users.items.length} hasNext loading={users.isFetchingNextPage} onMore={() => users.fetchNextPage()} /> : null}
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={t("rv.new.deadline")}>{(p) => <Input {...p} type="date" min={day(1)} max={day(365)} value={deadline} onChange={(e) => setDeadline(e.target.value)} />}</Field>
        <Field label={t("rv.new.reminder")}>{(p) => <Input {...p} type="number" min={1} max={720} value={reminder} onChange={(e) => setReminder(e.target.value)} />}</Field>
      </div>
    </FormDialog>
  );
}

function ScopeIDs({ ids }: { ids: string[] }) {
  const values = <ul className="grid gap-1 break-all font-mono text-caption">{ids.map((id) => <li key={id}>{id}</li>)}</ul>;
  return ids.length > 3 ? <details><summary className="cursor-pointer">{t("rv.c.ids", { n: ids.length })}</summary>{values}</details> : values;
}

// Use only the campaign snapshot. Auditors may have no directory access,
// and the people and sources named in the original scope can be retired.
function CampaignScope({ campaign }: { campaign: Campaign }) {
  const scope = campaign.scope;
  const tiers = scope.tiers?.length ? scope.tiers : ["confidential", "restricted"];
  return <Card>
    <CardHeader title={t("rv.c.scope")} />
    <CardBody>
      <DefinitionList items={[
        { term: t("rv.new.sources"), detail: scope.source_ids?.length ? <ScopeIDs ids={scope.source_ids} /> : t("rv.c.allSources") },
        { term: t("rv.new.tiers"), detail: <div className="flex flex-wrap gap-1">{tiers.map((tier) => <TierBadge key={tier} tier={tier} />)}</div> },
        ...(scope.principal_ids?.length ? [{ term: t("rv.c.accounts"), detail: <ScopeIDs ids={scope.principal_ids} /> }] : []),
        ...(scope.identity_ids?.length ? [{ term: t("rv.c.identities"), detail: <ScopeIDs ids={scope.identity_ids} /> }] : []),
        ...(scope.outside_only ? [{ term: t("rv.c.origin"), detail: t("rv.new.outside") }] : []),
        ...(scope.unused_days ? [{ term: t("rv.c.usage"), detail: tn("rv.c.unused", scope.unused_days) }] : []),
        { term: t("rv.new.fallbackId"), detail: <span className="break-all font-mono text-caption">{campaign.fallback_user_id}</span> },
        { term: t("rv.new.reminder"), detail: campaign.reminder_hours },
      ]} />
    </CardBody>
  </Card>;
}

export function CampaignDetail() {
  const { campaign = "" } = useParams();
  const { can } = useSession();
  const toast = useToast();
  const q = useGet<Campaign>(`/api/v1/reviews/${campaign}`, undefined, { refetchInterval: (c) => (c?.state === "building" ? 2000 : 10_000) });
  const f = useUrlFilters(["state"] as const);
  const items = useList<Item>(`/api/v1/reviews/${campaign}/items`, { state: f.values.state }, { refetchInterval: 10_000 });
  const [ask, setAsk] = useState<null | "apply" | "close" | "cancel">(null);
  const [changes, setChanges] = useState<Schemas["AccessReviewChange"][] | null>(null);
  const [err, setErr] = useState<unknown>(null);
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const c = q.data as Campaign;
  const manage = can("reviews.manage");
  const act = async () => {
    const what = ask;
    setAsk(null);
    setErr(null);
    try {
      if (what === "apply") setChanges((await api.post<Schemas["ReviewChanges"]>(`/api/v1/reviews/${campaign}/changes`)).items ?? []);
      else await api.post(`/api/v1/reviews/${campaign}/${what}`);
      await Promise.all([q.refetch(), items.refetch()]);
      if (what !== "apply") toast(t("rv.saved"));
    } catch (e) {
      setErr(e);
    }
  };
  const cols: Column<Item>[] = [
    { key: "who", header: t("rv.col.who"), sticky: true, cell: (i) => <div className="min-w-32"><span className="font-medium">{i.principal.name}</span><p className="text-caption text-muted-foreground">{i.way}</p></div> },
    { key: "what", header: t("rv.col.what"), cell: (i) => <div className="min-w-40"><SealedName name={i.path} /><p><TierBadge tier={i.tier} /></p></div> },
    { key: "decision", header: t("rv.col.decision"), cell: (i) => <div className="max-w-xs">
      <Badge tone={i.state === "remove" ? "caution" : i.state === "open" ? "info" : "neutral"}>{t(`rv.count.${i.state}`)}</Badge>
      {i.decided_by ? <p className="break-words text-caption text-muted-foreground">{i.decided_by}: {i.reason}</p> : null}
      {i.decided_at ? <p className="text-caption text-muted-foreground"><Time value={i.decided_at} /></p> : null}
      {i.keep_until ? <p className="text-caption"><span>{t("rv.until")}</span> <Time value={i.keep_until} /></p> : null}
    </div> },
    { key: "result", header: t("rv.col.result"), cell: (i) => <div className="max-w-xs">{i.result ? <Badge tone={i.result === "removed" ? "good" : i.result === "still_there" ? "bad" : "caution"}>{t(`rv.result.${i.result}`)}</Badge> : i.state === "remove" ? <span className="text-muted-foreground">{t("rv.result.none")}</span> : null}{i.blocked ? <p className="text-caption text-caution">{t("rv.item.blocked", { why: i.blocked })}</p> : null}{i.change_id ? <p><Link to={`/changes/${i.change_id}`} className="text-primary underline underline-offset-2">{t("rv.item.change")}</Link></p> : null}{i.unconfirmed_since ? <p className="text-caption text-caution">{t("rv.item.unconfirmed", { since: formatTime(i.unconfirmed_since) })}</p> : null}</div> },
  ];
  return (
    <div className="grid gap-5">
      <PageHeader title={c.name} intro={t("rv.c.by", { by: c.created_by })} crumbs={[{ to: "/reviews/campaigns", label: t("rv.c.back") }]} actions={<StateBadge state={c.state} />} />
      {c.problem ? <Banner tone="bad" title={t("rv.c.problem")}><p>{c.problem}</p></Banner> : null}
      <Banner tone="info">{t("rv.c.deadline", { when: formatTime(c.deadline) })}</Banner>
      {c.scope ? <CampaignScope campaign={c} /> : null}
      {c.limits?.length ? <Banner tone="caution" title={t("rv.c.limits")}><ul className="list-disc pl-5">{c.limits.map((l) => <li key={l}>{l}</li>)}</ul></Banner> : null}
      {c.appeared ? <Banner tone="caution">{tn("rv.c.appeared", c.appeared)}</Banner> : null}
      <Card>
        <CardHeader title={t("rv.c.progress", { decided: decided(c), items: c.items })} />
        <CardBody className="grid gap-3">
          <progress className="h-2 w-full accent-primary" max={Math.max(c.items, 1)} value={decided(c)} aria-label={t("rv.c.progress", { decided: decided(c), items: c.items })} />
          <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">{countKeys.filter((k) => counts(c)[k] !== undefined).map((k) => <div key={k}><dt className="text-caption text-muted-foreground">{t(`rv.count.${k}`)}</dt><dd className="text-title font-semibold tabular-nums">{counts(c)[k]}</dd></div>)}</dl>
        </CardBody>
      </Card>
      {manage ? (
        <div className="flex flex-wrap gap-2">
          {(c.state === "open" || c.state === "closed") && counts(c).remove ? (can("changes.propose") ? <Button variant="primary" onClick={() => setAsk("apply")}>{t("rv.apply")}</Button> : <NeedsRole permission="changes.propose" />) : null}
          {c.state === "open" ? <Button onClick={() => setAsk("close")}>{t("rv.close")}</Button> : null}
          {c.state === "open" || c.state === "building" ? <Button variant="destructive-outline" onClick={() => setAsk("cancel")}>{t("rv.cancel")}</Button> : null}
        </div>
      ) : null}
      <InlineError error={err} />
      {changes ? (
        <Card><CardHeader title={t("rv.apply.result")} /><CardBody className="grid gap-2 text-data">
          {!changes.length ? <p>{t("rv.apply.none")}</p> : changes.map((x) => <p key={x.source_id}>{t("rv.apply.line", { items: x.items, blocked: x.blocked, waiting: x.waiting })} {x.problem ?? ""} {x.change_id ? <Link to={`/changes/${x.change_id}`} className="text-primary underline underline-offset-2">{t("rv.apply.open")}</Link> : null}</p>)}
        </CardBody></Card>
      ) : null}
      <Card>
        <div className="border-b border-border p-4">
          <Field label={t("rv.filter")} className="max-w-xs">{(p) => <Select {...p} value={f.values.state} onChange={(e) => f.set({ state: e.target.value })}><option value="">{t("filter.any")}</option>{(["open", "keep", "remove", "gone"] as const).map((s) => <option key={s} value={s}>{t(`rv.count.${s}`)}</option>)}</Select>}</Field>
        </div>
        <DataTable rows={items.items} columns={cols} rowKey={(i) => i.id} caption={t("rv.items")} loading={items.isPending} error={items.error} onRetry={() => items.refetch()} footer={items.items.length ? <LoadMore count={items.items.length} hasNext={items.hasNextPage} loading={items.isFetchingNextPage} onMore={() => items.fetchNextPage()} /> : null} />
      </Card>
      <p className="text-data text-muted-foreground">{t("rv.evidence")}{" "}<Link to="/evidence" className="text-primary underline underline-offset-2">{t("nav.evidence")}</Link></p>
      {ask ? <ConfirmDialog open title={t(`rv.${ask}`)} body={t(`rv.${ask}.body`)} confirmLabel={t(`rv.${ask}`)} destructive={ask === "cancel"} onClose={() => setAsk(null)} onConfirm={() => void act()} /> : null}
    </div>
  );
}
