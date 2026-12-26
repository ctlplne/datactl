import { KindSelect } from "@/components/KindSelect";
import { Unconfirmed } from "@/components/Unconfirmed";
import { formatTime } from "@/lib/format";
import { PrincipalMarks } from "@/components/PrincipalMarks";
import { useState } from "react";
import { Link, Route, Routes, useParams, useSearchParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, TierBadge, Time, type Column, labelFor } from "@/components/data";
import { Dialog } from "@/components/Dialog";
import { useUrlFilters } from "@/components/filters";
import { Banner, Denied, EmptyState, ErrorState, InlineError, NeedsRole, PageSkeleton } from "@/components/feedback";
import { PageHeader, Tabs } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input, Select } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { useGet, useList, useWrite } from "@/lib/query";
import { t } from "@/i18n";
import { AccessState } from "./ObjectAccess";

type Summary = Schemas["PrincipalSummary"];
type Identity = Schemas["Identity"];

export function Principals() {
  const { can } = useSession();
  if (!can("access.read")) return <Denied permission="access.read" />;
  return (
    <Routes>
      <Route index element={<Overview />} />
      <Route path="identities" element={<Overview identities />} />
      <Route path=":id" element={<PrincipalPage />} />
      <Route path=":id/objects" element={<PrincipalPage reach />} />
    </Routes>
  );
}

function Overview({ identities }: { identities?: boolean }) {
  return (
    <div>
      <PageHeader title={t("pr.title")} intro={t("pr.intro")} />
      <Tabs label={t("pr.nav")} items={[{ to: "/principals", label: t("pr.tab.accounts"), end: true }, { to: "/principals/identities", label: t("pr.tab.identities") }, { to: "/approvals", label: t("ap.tab.approvals") }]} />
      {identities ? <Identities /> : <Accounts />}
    </div>
  );
}

function Accounts() {
  const f = useUrlFilters(["q", "source", "kind", "ended"] as const);
  const list = useList<Summary>("/api/v1/principals", { ...f.values });
  const sources = useGet<Page<Schemas["Source"]>>("/api/v1/sources", { limit: 200 });
  const cols: Column<Summary>[] = [
    {
      key: "name",
      header: t("pr.col.name"),
      sticky: true,
      cell: (p) => (
        <div className="min-w-40">
          <Link to={`/principals/${encodeURIComponent(p.id)}`} className="font-medium text-primary underline-offset-2 hover:underline">{p.name}</Link> <PrincipalMarks p={p} />
          <p className="text-caption text-muted-foreground">{p.email}{p.ended_at ? ` · ${t("pr.ended")}` : ""}{p.enabled === false ? ` · ${t("pr.disabled")}` : ""}</p>
        </div>
      ),
    },
    { key: "kind", header: t("pr.col.kind"), hideBelow: "sm", cell: (p) => labelFor("oa.kind", p.kind) },
    { key: "source", header: t("pr.col.source"), hideBelow: "md", cell: (p) => p.source_name },
    { key: "identity", header: t("pr.col.identity"), cell: (p) => (p.identity_name ? p.identity_name : <span className="text-muted-foreground">{t("pr.unlinked")}</span>) },
    { key: "seen", header: t("pr.col.seen"), hideBelow: "lg", cell: (p) => <Time value={p.first_seen} /> },
  ];
  return (
    <Card>
      <form role="search" className="grid gap-3 border-b border-border p-4 sm:grid-cols-2 lg:grid-cols-4" onSubmit={(e) => e.preventDefault()}>
        <Field label={t("pr.search")}>{(p) => <Input {...p} type="search" value={f.values.q} onChange={(e) => f.set({ q: e.target.value })} />}</Field>
        <Field label={t("pr.filter.source")}>{(p) => <Select {...p} value={f.values.source} onChange={(e) => f.set({ source: e.target.value })}><option value="">{t("filter.all")}</option>{(sources.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</Select>}</Field>
        <KindSelect label={t("pr.filter.kind")} value={f.values.kind} onChange={(v) => f.set({ kind: v })} />
        <div className="flex items-end"><Checkbox label={t("pr.filter.ended")} checked={f.values.ended === "true"} onChange={(e) => f.set({ ended: e.target.checked ? "true" : "" })} /></div>
      </form>
      <DataTable rows={list.items} columns={cols} rowKey={(p) => p.id} caption={t("pr.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("pr.empty")}>{t("pr.emptyBody")}</EmptyState>} footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} />
    </Card>
  );
}

function Identities() {
  const list = useList<Identity>("/api/v1/identities");
  const cols: Column<Identity>[] = [
    { key: "name", header: t("idn.col.name"), sticky: true, cell: (i) => <span className="font-medium">{i.name}</span> },
    { key: "kind", header: t("idn.col.kind"), cell: (i) => t(`pr.identity.kind.${i.kind}`) },
    { key: "accounts", header: t("idn.col.accounts"), cell: (i) => i.accounts },
    { key: "email", header: t("idn.col.email"), hideBelow: "md", cell: (i) => i.email },
  ];
  return <Card><DataTable rows={list.items} columns={cols} rowKey={(i) => i.id} caption={t("idn.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("idn.empty")} />} footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} /></Card>;
}

function PrincipalPage({ reach }: { reach?: boolean }) {
  const { id = "" } = useParams();
  const { can } = useSession();
  const canActivity = useSession().can("activity.read");
  const q = useGet<Schemas["PrincipalDetail"]>(`/api/v1/principals/${encodeURIComponent(id)}`);
  const [linking, setLinking] = useState(false);
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const p = q.data;
  const base = `/principals/${encodeURIComponent(id)}`;
  return (
    <div className="grid gap-5">
      <PageHeader title={p.name} intro={`${labelFor("oa.kind", p.kind)} · ${p.source_name}${p.email ? ` · ${p.email}` : ""}`} crumbs={[{ to: "/principals", label: t("pr.back") }]} actions={<><PrincipalMarks p={{ outside: p.outside, members_unknown: p.members_unknown }} />{p.ended_at ? <Badge>{t("pr.ended")}</Badge> : null}{p.enabled === false ? <Badge tone="caution">{t("pr.disabled")}</Badge> : null}</>} />
      {canActivity ? <p className="mb-3 flex flex-wrap gap-4"><Link to={`/activity?principal_id=${p.id}`} className="text-primary underline underline-offset-2">{t("ac.link.principal")}</Link>{p.identity_id ? <Link to={`/activity?identity_id=${p.identity_id}`} className="text-primary underline underline-offset-2">{t("ac.link.identity")}</Link> : null}</p> : null}
      <Tabs label={p.name} items={[{ to: base, label: t("pr.tab.detail"), end: true }, { to: `${base}/objects`, label: t("pr.tab.reach") }]} />
      <Card>
        <CardHeader title={t("pr.identity")} actions={can("ownership.manage") ? <Button size="sm" onClick={() => setLinking(true)}>{p.identity_id ? t("pr.identity.change") : t("pr.identity.link")}</Button> : <NeedsRole permission="ownership.manage" />} />
        <CardBody>
          {p.identity_id ? <p className="text-body"><strong>{p.identity_name}</strong>{p.identity_basis ? <span className="block text-data text-muted-foreground">{t("pr.identity.basis", { basis: p.identity_basis })}</span> : null}</p> : <p className="text-body text-muted-foreground">{t("pr.identity.none")}</p>}
        </CardBody>
      </Card>
      {reach ? <Reach id={id} /> : <Memberships p={p} />}
      {linking ? <LinkDialog principal={p} onClose={() => setLinking(false)} onDone={() => { setLinking(false); void q.refetch(); }} /> : null}
    </div>
  );
}

function StepList({ title, empty, items, who }: { title: string; empty: string; items: Schemas["StepInfo"][]; who: "group" | "member" }) {
  return (
    <div>
      <h3 className="mb-1 text-data font-semibold">{title}</h3>
      {items.length ? (
        <ul className="grid gap-1.5">
          {items.map((s) => (
            <li key={s.id} className="flex flex-wrap items-center gap-2 text-body">
              <Link to={`/principals/${encodeURIComponent(s[who].id)}`} className="font-medium text-primary underline-offset-2 hover:underline">{s[who].name}</Link> <PrincipalMarks p={s[who]} />
              <span className="text-caption text-muted-foreground">{s.inherits ? t("pr.inherits") : t("pr.noInherit")} · {t("pr.since", { when: new Date(s.since).toLocaleDateString() })}{s.condition ? ` · ${s.condition}` : ""}</span>
              {s.removable ? <Badge tone="info">{t("pr.removable")}</Badge> : null}
            </li>
          ))}
        </ul>
      ) : <p className="text-data text-muted-foreground">{empty}</p>}
    </div>
  );
}

function Memberships({ p }: { p: Schemas["PrincipalDetail"] }) {
  return (
    <Card>
      <CardBody className="grid gap-5 md:grid-cols-2">
        {p.members_unconfirmed_since ? <div className="md:col-span-2"><Unconfirmed since={p.members_unconfirmed_since} /></div> : null}
        <div>
          <StepList title={t("pr.memberOf")} empty={t("pr.noneMemberOf")} items={p.member_of} who="group" />
          {p.more_groups ? <p className="text-caption text-muted-foreground">{t("pr.more", { n: p.more_groups })}</p> : null}
        </div>
        <div>
          <StepList title={t("pr.members")} empty={p.members_unknown ? t("pm.unknownHelp") : t("pr.noneMembers")} items={p.members} who="member" />
          {p.more_members ? <p className="text-caption text-muted-foreground">{t("pr.more", { n: p.more_members })}</p> : null}
        </div>
      </CardBody>
    </Card>
  );
}

function Reach({ id }: { id: string }) {
  const [params, setParams] = useSearchParams();
  const action = params.get("action") ?? "read";
  const tier = params.get("tier") ?? "sensitive";
  const list = useList<Schemas["AccessReached"]>(`/api/v1/principals/${encodeURIComponent(id)}/objects`, { action, tier });
  const meta = useGet<Schemas["AccessReach"]>(`/api/v1/principals/${encodeURIComponent(id)}/objects`, { action, tier, limit: 1 });
  const set = (k: string, v: string) => { const n = new URLSearchParams(params); n.set(k, v); setParams(n, { replace: true }); };
  const cols: Column<Schemas["AccessReached"]>[] = [
    { key: "o", header: t("pr.reach.col.object"), sticky: true, cell: (r) => <div className="min-w-40"><Link to={`/explore/objects/${r.object_id}/access/${encodeURIComponent(id)}?action=${action}`} className="font-medium break-all text-primary underline-offset-2 hover:underline">{r.path}</Link><p className="text-caption text-muted-foreground">{r.kind}</p></div> },
    { key: "tier", header: t("pr.reach.col.tier"), cell: (r) => <TierBadge tier={r.tier} /> },
    { key: "state", header: t("pr.reach.col.state"), cell: (r) => <AccessState state={r.state} /> },
    { key: "why", header: t("pr.reach.col.why"), hideBelow: "md", cell: (r) => <div className="max-w-md">{r.summary}{r.columns?.length ? <p className="text-caption text-muted-foreground">{r.columns.join(", ")}</p> : null}{r.unconfirmed_since ? <p className="text-caption text-caution">{t("uc.row", { since: formatTime(r.unconfirmed_since) })}</p> : null}</div> },
  ];
  return (
    <Card>
      <form role="search" className="grid gap-3 border-b border-border p-4 sm:grid-cols-2" onSubmit={(e) => e.preventDefault()}>
        <Field label={t("pr.reach.filter.action")}>{(p) => <Select {...p} value={action} onChange={(e) => set("action", e.target.value)}>{(["read", "write", "delete", "admin", "share", "list"] as const).map((a) => <option key={a} value={a}>{t(`oa.action.${a}`)}</option>)}</Select>}</Field>
        <Field label={t("pr.reach.filter.tier")}>{(p) => <Select {...p} value={tier} onChange={(e) => set("tier", e.target.value)}><option value="sensitive">{t("pr.reach.tier.sensitive")}</option><option value="all">{t("pr.reach.tier.all")}</option>{(["restricted", "confidential", "internal", "public"] as const).map((x) => <option key={x} value={x}>{t(`tier.${x}`)}</option>)}</Select>}</Field>
      </form>
      {meta.data?.limits.length ? <div className="p-4"><Banner tone="info" title={t("pr.reach.limits")}><ul className="list-disc pl-5">{meta.data.limits.map((l) => <li key={l}>{l}</li>)}</ul></Banner></div> : null}
      <DataTable rows={list.items} columns={cols} rowKey={(r) => r.object_id} caption={t("pr.reach.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("pr.reach.empty")} />} footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} />
    </Card>
  );
}

function LinkDialog({ principal, onClose, onDone }: { principal: Schemas["PrincipalDetail"]; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const ids = useGet<Page<Identity>>("/api/v1/identities", { limit: 200 });
  const [mode, setMode] = useState<"existing" | "new">("existing");
  const [identity, setIdentity] = useState(principal.identity_id ?? "");
  const [name, setName] = useState(principal.name);
  const [email, setEmail] = useState(principal.email ?? "");
  const [kind, setKind] = useState<Schemas["IdentityLinkInput"]["kind"]>("person");
  const chosen = identity || ids.data?.items[0]?.id || "";
  const m = useWrite<void, Schemas["PrincipalDetail"]>(
    () => api.put<Schemas["PrincipalDetail"]>(`/api/v1/principals/${encodeURIComponent(principal.id)}/identity`, mode === "existing" ? { identity_id: chosen, name: "", email: "", kind: "", service_id: "" } : { identity_id: "", name: name.trim(), email: email.trim(), kind, service_id: "" }),
    ["/api/v1/principals", "/api/v1/identities"],
    () => { toast(t("pr.identity.saved")); onDone(); },
  );
  return (
    <Dialog open onClose={onClose} wide title={t("pr.identity.link")} footer={<><Button onClick={onClose}>{t("action.cancel")}</Button><Button variant="primary" loading={m.isPending} onClick={() => m.mutate()}>{t("pr.identity.save")}</Button></>}>
      <div className="grid gap-4">
        <p className="text-body text-muted-foreground">{t("pr.identity.help")}</p>
        <fieldset className="flex flex-wrap gap-x-6 gap-y-2">
          <legend className="sr-only">{t("pr.identity")}</legend>
          {(["existing", "new"] as const).map((k) => <label key={k} className="flex items-center gap-2 text-body"><input type="radio" name="mode" checked={mode === k} onChange={() => setMode(k)} />{t(`pr.identity.${k}`)}</label>)}
        </fieldset>
        {mode === "existing" ? (
          <Field label={t("pr.identity.existing")}>{(p) => <Select {...p} value={chosen} onChange={(e) => setIdentity(e.target.value)}>{(ids.data?.items ?? []).map((i) => <option key={i.id} value={i.id}>{i.name} ({i.accounts})</option>)}</Select>}</Field>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={t("pr.identity.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}</Field>
            <Field label={t("pr.identity.kind")}>{(p) => <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>{(["person", "service", "agent", "shared"] as const).map((k) => <option key={k} value={k}>{t(`pr.identity.kind.${k}`)}</option>)}</Select>}</Field>
            <Field label={t("pr.identity.email")} className="sm:col-span-2" optional>{(p) => <Input {...p} type="email" value={email} onChange={(e) => setEmail(e.target.value)} />}</Field>
          </div>
        )}
        <InlineError error={m.error} />
      </div>
    </Dialog>
  );
}
