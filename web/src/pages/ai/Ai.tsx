import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Plus } from "lucide-react";
import { Link, Route, Routes, useNavigate, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, DefinitionList, LoadMore, Time, type Column } from "@/components/data";
import { ConfirmDialog } from "@/components/Dialog";
import { useUrlFilters } from "@/components/filters";
import { Banner, Denied, EmptyState, ErrorState, InlineError, NeedsRole, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { PageHeader, Tabs } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input, Mono, Select, Textarea } from "@/components/ui";
import { ResponsiblePeople } from "@/pages/owners/ResponsiblePeople";
import { api, type Page, type Schemas } from "@/lib/api";
import { evidenceOf } from "@/lib/ai";
import { useGet, useList, useWrite } from "@/lib/query";
import { t, tn, type MessageKey } from "@/i18n";

type Asset = Schemas["AIAsset"];
type Detail = Schemas["AIAssetDetail"];
type Review = Schemas["AIReview"];
type Source = Schemas["AIDiscoverySource"];
const kinds = ["application", "assistant", "agent", "model", "model_runtime", "model_gateway", "mcp_server", "mcp_tool", "mcp_resource", "mcp_prompt", "vector_store", "retrieval_index", "knowledge_source", "training_dataset", "evaluation_dataset", "framework", "model_file"] as const;
const statuses = ["discovered", "under_review", "approved", "restricted", "prohibited", "retired"] as const;
const kindWord = (k: string) => (kinds.includes(k as "agent") ? t(`ai.kind.${k as "agent"}`) : k);

export function Ai() {
  const { can } = useSession();
  if (!can("ai.read")) return <Denied permission="ai.read" />;
  return (
    <Routes>
      <Route index element={<Area><Systems /></Area>} />
      <Route path="reviews" element={<Area><Reviews /></Area>} />
      <Route path="gaps" element={<Area><Gaps /></Area>} />
      <Route path="discovery" element={<Area><Discovery /></Area>} />
      <Route path=":id" element={<AssetDetail />} />
    </Routes>
  );
}

function Area({ children }: { children: React.ReactNode }) {
  return (
    <div>
      <PageHeader title={t("ai.title")} intro={t("ai.intro")} />
      <Tabs label={t("ai.nav")} items={[{ to: "/ai", label: t("ai.tab.list"), end: true }, { to: "/ai/reviews", label: t("ai.tab.reviews") }, { to: "/ai/gaps", label: t("ai.tab.reconcile") }, { to: "/ai/discovery", label: t("ai.tab.discovery") }]} />
      {children}
    </div>
  );
}

function StatusBadge({ s }: { s: Asset["status"] }) {
  return <Badge tone={s === "approved" ? "good" : s === "prohibited" ? "bad" : s === "restricted" || s === "under_review" ? "caution" : s === "retired" ? "neutral" : "info"}>{t(`ai.status.${s}`)}</Badge>;
}

function Evidence({ a }: { a: Asset }) {
  return (
    <span className="flex flex-wrap gap-1">
      {evidenceOf(a).map((e) => (
        <Badge key={e} tone={e === "observed" ? "good" : e === "secondhand" ? "caution" : "neutral"}>{t(`ai.evidence.${e}`)}</Badge>
      ))}
    </span>
  );
}

function Systems() {
  const { can } = useSession();
  const f = useUrlFilters(["kind", "status", "q"] as const);
  const list = useList<Asset>("/api/v1/ai/assets", { kind: f.values.kind, status: f.values.status, q: f.values.q }, { refetchInterval: 30_000 });
  const [dlg, setDlg] = useState<null | "register" | "import">(null);
  const cols: Column<Asset>[] = [
    { key: "name", header: t("ai.col.name"), sticky: true, cell: (a) => <div className="min-w-40"><Link to={`/ai/${a.id}`} className="font-medium text-primary [overflow-wrap:anywhere] underline-offset-2 hover:underline">{a.name}</Link><p className="text-caption text-muted-foreground">{kindWord(a.kind)}</p>{a.open_reviews ? <Badge tone="caution">{tn("ai.reviewsOpen", a.open_reviews)}</Badge> : null}</div> },
    { key: "status", header: t("ai.col.status"), cell: (a) => <StatusBadge s={a.status} /> },
    { key: "ev", header: t("ai.col.evidence"), hideBelow: "sm", cell: (a) => <Evidence a={a} /> },
    { key: "owner", header: t("ai.col.owner"), hideBelow: "md", cell: (a) => a.owner_name ?? <span className="text-muted-foreground">{t("ai.noOwner")}</span> },
    { key: "reach", header: t("ai.col.reach"), hideBelow: "lg", cell: (a) => <span>{t("ai.reach.counts", { restricted: a.reach_restricted, confidential: a.reach_confidential })}{a.reach_complete ? "" : ` · ${t("ai.reach.incomplete")}`}</span> },
    { key: "used", header: t("ai.col.used"), hideBelow: "lg", cell: (a) => <Time value={a.last_used_at} relativeToo /> },
  ];
  return (
    <div className="grid gap-4">
      {can("ai.manage") ? (
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" onClick={() => setDlg("register")}><Plus className="size-4" aria-hidden />{t("ai.register")}</Button>
          <Button onClick={() => setDlg("import")}>{t("ai.import")}</Button>
        </div>
      ) : <NeedsRole permission="ai.manage" />}
      <Card>
        <form role="search" className="grid gap-3 border-b border-border p-4 sm:grid-cols-3" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("ai.filter.q")}>{(p) => <Input {...p} value={f.values.q} onChange={(e) => f.set({ q: e.target.value })} />}</Field>
          <Field label={t("ai.filter.kind")}>{(p) => <Select {...p} value={f.values.kind} onChange={(e) => f.set({ kind: e.target.value })}><option value="">{t("filter.any")}</option>{kinds.map((k) => <option key={k} value={k}>{t(`ai.kind.${k}`)}</option>)}</Select>}</Field>
          <Field label={t("ai.filter.status")}>{(p) => <Select {...p} value={f.values.status} onChange={(e) => f.set({ status: e.target.value })}><option value="">{t("filter.any")}</option>{statuses.map((k) => <option key={k} value={k}>{t(`ai.status.${k}`)}</option>)}</Select>}</Field>
        </form>
        <DataTable rows={list.items} columns={cols} rowKey={(a) => a.id} caption={t("ai.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("ai.empty")}>{t("ai.emptyBody")}</EmptyState>} footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} />
      </Card>
      {dlg === "register" ? <Register onClose={() => setDlg(null)} /> : null}
      {dlg === "import" ? <Import onClose={() => setDlg(null)} onDone={() => { setDlg(null); void list.refetch(); }} /> : null}
    </div>
  );
}

function Register({ onClose }: { onClose: () => void }) {
  const nav = useNavigate();
  const toast = useToast();
  const [name, setName] = useState("");
  const [kind, setKind] = useState<Schemas["AIEntry"]["kind"]>("agent");
  const [purpose, setPurpose] = useState("");
  const [url, setUrl] = useState("");
  return (
    <FormDialog title={t("ai.register")} submitLabel={t("ai.register")} onClose={onClose} disabled={!name.trim()} onSubmit={async () => {
      const out = await api.post<Detail>("/api/v1/ai/assets", { kind, name: name.trim(), purpose: purpose.trim() || undefined, url: url.trim() || undefined });
      toast(t("ai.register.done"));
      nav(`/ai/${out.id}`);
    }}>
      <p className="text-body text-muted-foreground">{t("ai.register.intro")}</p>
      <Field label={t("ai.register.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}</Field>
      <Field label={t("ai.register.kind")}>{(p) => <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>{kinds.filter((k) => !k.startsWith("mcp_t") && !k.startsWith("mcp_r") && !k.startsWith("mcp_p")).map((k) => <option key={k} value={k}>{t(`ai.kind.${k}`)}</option>)}</Select>}</Field>
      <Field label={t("ai.register.purpose")} optional>{(p) => <Textarea {...p} rows={2} value={purpose} onChange={(e) => setPurpose(e.target.value)} maxLength={200} />}</Field>
      <Field label={t("ai.register.url")} optional>{(p) => <Input {...p} value={url} onChange={(e) => setUrl(e.target.value)} />}</Field>
    </FormDialog>
  );
}

function Import({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const [format, setFormat] = useState<"csv" | "json">("csv");
  const [content, setContent] = useState("");
  const [preview, setPreview] = useState<Schemas["AIImportResult"] | null>(null);
  return (
    <FormDialog wide title={t("ai.import")} submitLabel={preview ? t("ai.import.apply") : t("ai.import.preview")} onClose={onClose} disabled={!content.trim()} onSubmit={async () => {
      if (!preview) {
        setPreview(await api.post<Schemas["AIImportResult"]>("/api/v1/ai/import", { format, content, apply: false }));
        return;
      }
      await api.post("/api/v1/ai/import", { format, content, apply: true, preview_digest: preview.preview_digest });
      toast(t("ai.import.done"));
      onDone();
    }}>
      <p className="text-body text-muted-foreground">{t("ai.import.intro")}</p>
      <Field label={t("ai.import.format")} className="max-w-xs">{(p) => <Select {...p} value={format} onChange={(e) => { setFormat(e.target.value as "csv"); setPreview(null); }}><option value="csv">{t("ai.import.csv")}</option><option value="json">{t("ai.import.json")}</option></Select>}</Field>
      <Field label={t("ai.import.content")}>{(p) => <Textarea {...p} rows={6} className="font-mono" value={content} onChange={(e) => { setContent(e.target.value); setPreview(null); }} spellCheck={false} />}</Field>
      {preview ? (
        <ul className="max-h-48 overflow-y-auto rounded-control border border-border p-2 text-data" aria-label={t("ai.import.preview")}>
          {(preview.rows ?? []).map((r) => <li key={r.row} className="flex flex-wrap items-center gap-2 py-0.5">{t("ai.import.row", { n: r.row, name: r.name })} <Badge tone={r.action === "invalid" ? "bad" : "info"}>{t(`ai.import.action.${r.action}`)}</Badge>{r.problem ?? r.warning ?? ""}</li>)}
        </ul>
      ) : null}
    </FormDialog>
  );
}

function AssetDetail() {
  const { id = "" } = useParams();
  const { can } = useSession();
  const q = useGet<Detail>(`/api/v1/ai/assets/${id}`);
  const reviews = useGet<Page<Review>>("/api/v1/ai/reviews", { asset_id: id, state: "open" });
  const [deciding, setDeciding] = useState(false);
  const [editing, setEditing] = useState(false);
  if (q.isPending) return <PageSkeleton />;
  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const a = q.data as Detail;
  const changed = !!a.approved_digest && !!a.definitions_digest && a.approved_digest !== a.definitions_digest;
  return (
    <div className="grid gap-5">
      <PageHeader title={a.name} intro={kindWord(a.kind)} crumbs={[{ to: "/ai", label: t("ai.back") }]} actions={<><StatusBadge s={a.status} /><Evidence a={a} /></>} />
      {evidenceOf(a).includes("secondhand") ? <Banner tone="caution">{t("ai.evidence.secondhandHelp")}</Banner> : null}
      {changed ? <Banner tone="caution">{t("ai.d.changedSince")}</Banner> : null}
      {a.conflicts?.length ? <Banner tone="caution" title={t("ai.d.conflicts")}><ul className="list-disc pl-5">{a.conflicts.map((c) => <li key={c.attribute}>{t("ai.d.conflictLine", { attribute: c.attribute, values: (c.values ?? []).join(" / ") })}</li>)}</ul></Banner> : null}
      <div className="flex flex-wrap items-center gap-2">
        {can("ai.approve") ? <Button variant="primary" onClick={() => setDeciding(true)}>{t("ai.decide")}</Button> : <NeedsRole permission="ai.approve" />}
        {can("ai.manage") ? <Button onClick={() => setEditing(true)}>{t("ai.edit")}</Button> : null}
      </div>
      {editing ? <EditAsset a={a} onClose={() => setEditing(false)} onDone={() => { setEditing(false); void q.refetch(); }} /> : null}
      <Card>
        <CardHeader title={t("ai.tab.reviews")} />
        <CardBody className="p-0">
          {reviews.data?.items.length ? <ReviewList items={reviews.data.items} onDone={() => { void reviews.refetch(); void q.refetch(); }} /> : <p className="p-5 text-data text-muted-foreground">{t("ai.reviews.empty")}</p>}
        </CardBody>
      </Card>
      <Card>
        <CardBody>
          <DefinitionList
            items={[
              { term: t("ai.d.purpose"), detail: a.purpose || "-" },
              { term: t("ai.d.env"), detail: t(`ai.env.${a.environment}`) },
              { term: t("ai.d.firstSeen"), detail: <Time value={a.first_seen_at} /> },
              { term: t("ai.d.lastUsed"), detail: <Time value={a.last_used_at} relativeToo /> },
              ...(a.definitions_digest ? [{ term: t("ai.d.digest"), detail: <Mono className="break-all">{a.definitions_digest}</Mono> }] : []),
              ...(a.approved_digest ? [{ term: t("ai.d.approvedDigest"), detail: <Mono className="break-all">{a.approved_digest}</Mono> }] : []),
              ...(a.status_note ? [{ term: t("ai.d.note"), detail: `${a.status_note}${a.status_by ? ` (${a.status_by})` : ""}` }] : []),
              ...(a.identities?.length ? [{ term: t("ai.d.identities"), detail: a.identities.map((i) => <Mono key={i} className="mr-2 break-all">{i}</Mono>) }] : []),
            ]}
          />
        </CardBody>
      </Card>
      <ResponsiblePeople type="ai" id={a.id} name={a.name} />
      <Card>
        <CardHeader title={t("ai.d.facts")} description={t("ai.d.factsHelp")} />
        <CardBody className="grid gap-2">
          {(a.facts ?? []).map((x, i) => (
            <div key={i} className="flex flex-wrap items-baseline gap-2 text-data"><Badge tone={x.basis === "observed" ? "good" : "neutral"}>{t(`ai.evidence.${x.basis}`)}</Badge><span className="font-medium">{x.attribute}</span><span className="[overflow-wrap:anywhere]">{x.value}</span><span className="text-caption text-muted-foreground">{t("ai.d.origin", { origin: x.origin })}</span></div>
          ))}
        </CardBody>
      </Card>
      {a.links?.length ? (
        <Card><CardHeader title={t("ai.d.links")} /><CardBody><ul className="grid gap-1 text-data">{a.links.map((l) => <li key={l.id + l.kind}><Link to={`/ai/${l.id}`} className="text-primary underline underline-offset-2">{l.name}</Link> · {l.kind} · {kindWord(l.asset_kind)}</li>)}</ul></CardBody></Card>
      ) : null}
      {a.limits?.length ? <Banner tone="info" title={t("ai.d.limits")}><ul className="list-disc pl-5">{a.limits.map((l) => <li key={l}>{l}</li>)}</ul></Banner> : null}
      {can("access.read") ? <Reach id={a.id} /> : <NeedsRole permission="access.read" />}
      {deciding ? <Decide a={a} onClose={() => setDeciding(false)} onDone={() => { setDeciding(false); void q.refetch(); }} /> : null}
    </div>
  );
}

function EditAsset({ a, onClose, onDone }: { a: Detail; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const [name, setName] = useState(a.name);
  const [purpose, setPurpose] = useState(a.purpose ?? "");
  const [description, setDescription] = useState(a.description ?? "");
  const [environment, setEnvironment] = useState<Detail["environment"]>(a.environment);
  const [accounts, setAccounts] = useState("");
  return (
    <FormDialog title={t("ai.edit")} submitLabel={t("action.save")} onClose={onClose} disabled={!name.trim()} onSubmit={async () => {
      await api.put(`/api/v1/ai/assets/${a.id}`, { version: a.version, name: name.trim(), purpose: purpose.trim(), description: description.trim(), environment, approved_tiers: a.approved_tiers, approved_destinations: a.approved_destinations, account_ids: accounts.split(/[\s,;]+/).filter(Boolean) });
      toast(t("ai.edit.done"));
      onDone();
    }}>
      <Field label={t("ai.register.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={300} />}</Field>
      <Field label={t("ai.register.purpose")} optional>{(p) => <Input {...p} value={purpose} onChange={(e) => setPurpose(e.target.value)} maxLength={200} />}</Field>
      <Field label={t("ai.edit.description")} optional>{(p) => <Textarea {...p} rows={3} value={description} onChange={(e) => setDescription(e.target.value)} maxLength={4000} />}</Field>
      <Field label={t("ai.d.env")} className="max-w-xs">{(p) => <Select {...p} value={environment} onChange={(e) => setEnvironment(e.target.value as Detail["environment"])}>{(["production", "test", "development", "unknown"] as const).map((x) => <option key={x} value={x}>{t(`ai.env.${x}`)}</option>)}</Select>}</Field>
      <Field label={t("ai.edit.accounts")} hint={t("ai.edit.accountsHint")} optional>{(p) => <Textarea {...p} rows={2} className="font-mono" value={accounts} onChange={(e) => setAccounts(e.target.value)} spellCheck={false} />}</Field>
    </FormDialog>
  );
}

function Decide({ a, onClose, onDone }: { a: Detail; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const [status, setStatus] = useState<(typeof statuses)[number]>(a.status === "approved" ? "under_review" : "approved");
  const [note, setNote] = useState("");
  const tiers = ["internal", "confidential", "restricted"] as const;
  const [picked, setPicked] = useState<string[]>(a.approved_tiers ?? []);
  const approval = status === "approved" || status === "restricted" || status === "prohibited" || status === "retired";
  return (
    <FormDialog title={t("ai.decide.title", { name: a.name })} submitLabel={t("ai.decide")} destructive={status === "prohibited"} onClose={onClose} disabled={note.trim().length < 3} onSubmit={async () => {
      await api.post(`/api/v1/ai/assets/${a.id}/${approval ? "approval" : "status"}`, { status, note: note.trim(), ...(status === "approved" ? { definitions_digest: a.definitions_digest, approved_tiers: picked } : {}) });
      toast(t("ai.decide.done"));
      onDone();
    }}>
      <Field label={t("ai.decide.status")} className="max-w-xs">{(p) => <Select {...p} value={status} onChange={(e) => setStatus(e.target.value as typeof status)}>{statuses.map((s) => <option key={s} value={s}>{t(`ai.status.${s}`)}</option>)}</Select>}</Field>
      {status === "approved" ? (
        <>
          <p className="text-data text-muted-foreground">{t("ai.decide.approveHelp")}</p>
          <fieldset className="flex flex-wrap gap-4"><legend className="text-data font-medium">{t("ai.decide.tiers")}</legend>{tiers.map((x) => <Checkbox key={x} label={t(`tier.${x}`)} checked={picked.includes(x)} onChange={(e) => setPicked(e.target.checked ? [...picked, x] : picked.filter((y) => y !== x))} />)}</fieldset>
        </>
      ) : null}
      {status === "prohibited" ? <Banner tone="caution">{t("ai.decide.prohibitHelp")}</Banner> : null}
      <Field label={t("ai.decide.note")}>{(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />}</Field>
    </FormDialog>
  );
}

function Reach({ id }: { id: string }) {
  const [overshared, setOvershared] = useState(false);
  const q = useGet<Schemas["AIReach"]>(`/api/v1/ai/assets/${id}/reach`, { overshared });
  return (
    <Card>
      <CardHeader title={t("ai.reach")} description={t("ai.reach.intro")} />
      <CardBody className="grid gap-3">
        <Checkbox label={t("ai.reach.overshared")} checked={overshared} onChange={(e) => setOvershared(e.target.checked)} />
        {q.error ? <InlineError error={q.error} /> : null}
        {q.data?.unknown?.length ? <Banner tone="caution" title={t("ai.reach.unknown")}><ul className="list-disc pl-5">{q.data.unknown.map((u) => <li key={u}>{u}</li>)}</ul></Banner> : null}
        {q.data && !q.data.items?.length ? <p className="text-data text-muted-foreground">{t("ai.reach.none")}</p> : null}
        <ul className="grid gap-1 text-data">
          {(q.data?.items ?? []).map((r, i) => <li key={i} className="flex flex-wrap items-center gap-2"><Link to={`/explore/objects/${r.object_id}`} className="text-primary underline underline-offset-2 [overflow-wrap:anywhere]">{r.path}</Link><Badge>{t(`tier.${r.tier as "public"}`)}</Badge><Badge tone={r.overshared ? "bad" : "neutral"}>{t(`oa.state.${r.state}`)}</Badge><span className="text-muted-foreground">{r.how}</span></li>)}
        </ul>
      </CardBody>
    </Card>
  );
}

function ReviewList({ items, onDone }: { items: Review[]; onDone: () => void }) {
  const { can } = useSession();
  const toast = useToast();
  const [dlg, setDlg] = useState<{ r: Review; accept: boolean } | null>(null);
  const [note, setNote] = useState("");
  return (
    <>
      <ul aria-label={t("ai.reviews.table")}>
        {items.map((r) => (
          <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-5 py-3 last:border-0">
            <div className="min-w-0 flex-1 text-data">
              <p className="text-body font-medium"><Link to={`/ai/${r.asset_id}`} className="text-primary underline-offset-2 hover:underline">{r.asset_name}</Link> · {t(`ai.review.kind.${r.kind}`)}</p>
              <p className="text-muted-foreground">{t("ai.review.until", { state: r.until_then })} · <Time value={r.opened_at} relativeToo /></p>
            </div>
            {r.state === "open" && can("ai.approve") ? (
              <span className="flex gap-2"><Button size="sm" variant="primary" onClick={() => { setNote(""); setDlg({ r, accept: true }); }}>{t("ai.review.accept")}</Button><Button size="sm" onClick={() => { setNote(""); setDlg({ r, accept: false }); }}>{t("ai.review.reject")}</Button></span>
            ) : null}
          </li>
        ))}
      </ul>
      {dlg ? (
        <FormDialog title={dlg.accept ? t("ai.review.accept") : t("ai.review.reject")} submitLabel={dlg.accept ? t("ai.review.accept") : t("ai.review.reject")} destructive={!dlg.accept} disabled={!dlg.accept && note.trim().length < 3} onClose={() => setDlg(null)} onSubmit={async () => {
          await api.post(`/api/v1/ai/reviews/${dlg.r.id}/decision`, { accept: dlg.accept, note: note.trim() });
          toast(t("ai.review.done"));
          setDlg(null);
          onDone();
        }}>
          <p className="text-body">{dlg.accept ? t("ai.review.acceptBody") : t("ai.review.rejectBody")}</p>
          <Field label={t("ai.decide.note")} optional={dlg.accept}>{(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} />}</Field>
        </FormDialog>
      ) : null}
    </>
  );
}

function Reviews() {
  const list = useList<Review>("/api/v1/ai/reviews", { state: "open" });
  if (list.isPending) return <PageSkeleton />;
  if (list.error && !list.items.length) return <ErrorState error={list.error} onRetry={() => list.refetch()} />;
  return <Card>{list.items.length ? <ReviewList items={list.items} onDone={() => void list.refetch()} /> : <EmptyState title={t("ai.reviews.empty")}>{t("ai.reviews.emptyBody")}</EmptyState>}</Card>;
}

function Gaps() {
  const { can } = useSession();
  const toast = useToast();
  const q = useGet<Schemas["AIReconciliation"]>("/api/v1/ai/reconciliation");
  const merge = useWrite<[string, string, boolean], void>(([first, second, same]) => (same ? api.post(`/api/v1/ai/assets/${first}/merge`, { into_id: second }) : api.post(`/api/v1/ai/assets/${first}/distinct`, { other_id: second })), ["/api/v1/ai/reconciliation", "/api/v1/ai/assets"], () => toast(t("ai.rec.done")));
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const r = q.data;
  const names = (items: Asset[] | null | undefined) => (items?.length ? <ul className="grid gap-1 text-data">{items.map((a) => <li key={a.id} className="flex flex-wrap items-center gap-2"><Link to={`/ai/${a.id}`} className="text-primary underline underline-offset-2">{a.name}</Link><span className="text-muted-foreground">{kindWord(a.kind)}</span><StatusBadge s={a.status} /></li>)}</ul> : <p className="text-data text-muted-foreground">{t("ai.rec.none")}</p>);
  const sections: [MessageKey, Asset[] | null | undefined][] = [["ai.rec.unapproved", r.unapproved_in_use], ["ai.rec.unused", r.approved_unused], ["ai.rec.noOwner", r.without_owner]];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("ai.rec.intro")}</p>
      {r.truncated ? <Banner tone="caution">{t("ai.rec.truncated")}</Banner> : null}
      {sections.map(([title, items]) => <Card key={title}><CardHeader title={t(title)} /><CardBody>{names(items)}</CardBody></Card>)}
      <Card>
        <CardHeader title={t("ai.rec.dups")} />
        <CardBody className="grid gap-3">
          {r.possible_duplicates?.length ? r.possible_duplicates.map((d) => (
            <div key={d.first.id + d.second.id} className="flex flex-wrap items-center justify-between gap-2 rounded-control border border-border p-3 text-data">
              <p><Link to={`/ai/${d.first.id}`} className="text-primary underline">{d.first.name}</Link> + <Link to={`/ai/${d.second.id}`} className="text-primary underline">{d.second.name}</Link> <span className="text-muted-foreground">{d.why}</span></p>
              {can("ai.manage") ? <span className="flex gap-2"><Button size="sm" onClick={() => merge.mutate([d.first.id, d.second.id, true])}>{t("ai.rec.merge")}</Button><Button size="sm" onClick={() => merge.mutate([d.first.id, d.second.id, false])}>{t("ai.rec.apart")}</Button></span> : null}
            </div>
          )) : <p className="text-data text-muted-foreground">{t("ai.rec.none")}</p>}
          <InlineError error={merge.error} />
        </CardBody>
      </Card>
      {r.limits?.length ? <Banner tone="info" title={t("ai.d.limits")}><ul className="list-disc pl-5">{r.limits.map((l) => <li key={l}>{l}</li>)}</ul></Banner> : null}
    </div>
  );
}

function Discovery() {
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const list = useList<Source>("/api/v1/ai/discovery", {}, { refetchInterval: 10_000 });
  const [edit, setEdit] = useState<{ s?: Source } | null>(null);
  const [del, setDel] = useState<Source | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const run = async (s: Source) => {
    setErr(null);
    try {
      await api.post(`/api/v1/ai/discovery/${s.id}/run`);
      toast(t("ai.disc.started"));
      await qc.invalidateQueries({ queryKey: ["/api/v1/ai/discovery"] });
    } catch (e) {
      setErr(e);
    }
  };
  const cols: Column<Source>[] = [
    { key: "name", header: t("ai.disc.name"), sticky: true, cell: (s) => <div className="min-w-32"><span className="font-medium">{s.name}</span><p className="text-caption text-muted-foreground">{t(`ai.disc.kind.${s.kind}`)}</p></div> },
    { key: "state", header: t("ai.disc.state"), cell: (s) => <div className="max-w-xs"><Badge tone={s.state === "ok" ? "good" : s.state === "never" ? "neutral" : s.state === "partial" ? "caution" : "bad"}>{t(`ai.disc.state.${s.state}`)}</Badge>{s.problem ? <p className="mt-1 text-caption text-muted-foreground">{s.problem}</p> : null}</div> },
    { key: "found", header: t("ai.disc.found"), hideBelow: "sm", cell: (s) => s.found },
    { key: "url", header: t("ai.disc.url"), hideBelow: "lg", cell: (s) => <Mono className="break-all">{s.url ?? s.source_id ?? ""}</Mono> },
    { key: "act", header: t("ow.col.action"), cell: (s) => (can("ai.discover") ? <span className="flex flex-wrap gap-2"><Button size="sm" onClick={() => void run(s)}>{t("ai.disc.run")}</Button><Button size="sm" onClick={() => setEdit({ s })}>{t("ai.disc.edit")}</Button><Button size="sm" variant="destructive-outline" onClick={() => setDel(s)}>{t("ai.disc.delete")}</Button></span> : null) },
  ];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("ai.disc.intro")}</p>
      {can("ai.discover") ? <div><Button variant="primary" onClick={() => setEdit({})}><Plus className="size-4" aria-hidden />{t("ai.disc.add")}</Button></div> : <NeedsRole permission="ai.discover" />}
      <InlineError error={err} />
      <Card><DataTable rows={list.items} columns={cols} rowKey={(s) => s.id} caption={t("ai.disc.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("ai.disc.empty")}>{t("ai.disc.emptyBody")}</EmptyState>} /></Card>
      {edit ? <DiscoveryForm source={edit.s} onClose={() => setEdit(null)} onDone={async () => { setEdit(null); toast(t("ai.disc.saved")); await qc.invalidateQueries({ queryKey: ["/api/v1/ai/discovery"] }); }} /> : null}
      {del ? <ConfirmDialog open title={t("ai.disc.deleteTitle", { name: del.name })} body={t("ai.disc.deleteBody")} confirmLabel={t("ai.disc.delete")} destructive onClose={() => setDel(null)} onConfirm={async () => { try { await api.del(`/api/v1/ai/discovery/${del.id}`); setDel(null); await qc.invalidateQueries({ queryKey: ["/api/v1/ai/discovery"] }); } catch (e) { setErr(e); setDel(null); } }} /> : null}
    </div>
  );
}

function DiscoveryForm({ source, onClose, onDone }: { source?: Source; onClose: () => void; onDone: () => Promise<void> }) {
  const { can } = useSession();
  const sources = useGet<Page<Schemas["Source"]>>(can("sources.read") ? "/api/v1/sources" : null, { limit: 200 });
  const [name, setName] = useState(source?.name ?? "");
  const [kind, setKind] = useState<Source["kind"]>(source?.kind ?? "mcp");
  const [url, setUrl] = useState(source?.url ?? "");
  const [sourceId, setSourceId] = useState(source?.source_id ?? "");
  const [credential, setCredential] = useState(source?.credential ?? "");
  const [schedule, setSchedule] = useState<Source["schedule"]>(source?.schedule ?? "daily");
  const [enabled, setEnabled] = useState(source?.enabled ?? true);
  const files = kind === "files";
  return (
    <FormDialog wide title={t("ai.disc.add")} submitLabel={t("action.save")} onClose={onClose} disabled={!name.trim() || (files ? !sourceId : !url.trim())} onSubmit={async () => {
      const body = { name: name.trim(), kind, enabled, schedule, ...(files ? { source_id: sourceId } : { url: url.trim(), ...(credential.trim() ? { credential: credential.trim() } : {}) }), ...(source ? { version: source.version } : {}) };
      if (source) await api.put(`/api/v1/ai/discovery/${source.id}`, body);
      else await api.post("/api/v1/ai/discovery", body);
      await onDone();
    }}>
      <Field label={t("ai.disc.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
      <Field label={t("ai.disc.kind")}>{(p) => <Select {...p} value={kind} disabled={!!source} onChange={(e) => setKind(e.target.value as Source["kind"])}>{(["mcp", "openai_models", "ollama", "files"] as const).map((k) => <option key={k} value={k}>{t(`ai.disc.kind.${k}`)}</option>)}</Select>}</Field>
      {files ? (
        <Field label={t("ai.disc.source")}>{(p) => <Select {...p} value={sourceId} onChange={(e) => setSourceId(e.target.value)}><option value="" />{(sources.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</Select>}</Field>
      ) : (
        <>
          <Field label={t("ai.disc.url")}>{(p) => <Input {...p} value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://tools.example.com/mcp" />}</Field>
          <Field label={t("ai.disc.credential")} hint={t("ai.disc.credentialHint")} optional>{(p) => <Input {...p} value={credential} onChange={(e) => setCredential(e.target.value)} autoComplete="off" />}</Field>
        </>
      )}
      <Field label={t("ai.disc.schedule")} className="max-w-xs">{(p) => <Select {...p} value={schedule} onChange={(e) => setSchedule(e.target.value as Source["schedule"])}>{(["manual", "hourly", "daily"] as const).map((k) => <option key={k} value={k}>{t(`ai.disc.schedule.${k}`)}</option>)}</Select>}</Field>
      <Checkbox label={t("ai.disc.enabled")} checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
    </FormDialog>
  );
}
