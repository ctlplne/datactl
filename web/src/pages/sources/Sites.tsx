import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Plus } from "lucide-react";
import { useSession } from "@/auth/session";
import { DataTable, SecretBlock, Time, type Column } from "@/components/data";
import { Dialog } from "@/components/Dialog";
import { Banner, Denied, EmptyState, InlineError, NeedsRole } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { OneTimeSecret } from "@/components/OneTimeSecret";
import { PageHeader } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardHeader, Field, Input, Select } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { useGet } from "@/lib/query";
import { workerCommands } from "@/lib/workerCommands";
import { t } from "@/i18n";

type Site = Schemas["Site"];
type WorkerSetup = { name: string; opaque: boolean };
type Worker = Schemas["Worker"];

export function Sites() {
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const sites = useGet<Page<Site>>(can("sources.read") ? "/api/v1/sites" : null, undefined, { refetchInterval: 5000 });
  const listWorkers = can("sources.read") && can("services.read");
  const workers = useGet<Page<Worker>>(listWorkers ? "/api/v1/workers" : null, undefined, { refetchInterval: 5000 });
  const [form, setForm] = useState<{ site?: Site; reload?: number } | null>(null);
  const [adding, setAdding] = useState<Site | null>(null);
  const [token, setToken] = useState<(WorkerSetup & { value: string }) | null>(null);
  const [commands, setCommands] = useState<WorkerSetup | null>(null);
  if (!can("sources.read")) return <Denied permission="sources.read" />;
  const manage = can("settings.manage");
  const reloadSite = async (id: string) => {
    const latest = await sites.refetch();
    const site = latest.data?.items.find((s) => s.id === id);
    // A duplicate name or immutable detail can conflict without a revision
    // change. Reset even then, but never reopen a dialog the operator closed.
    setForm((current) => current?.site?.id !== id ? current :
      !latest.error && site?.revision ? { site, reload: (current.reload ?? 0) + 1 } : null);
  };
  const siteName = (id: string) => sites.data?.items.find((s) => s.id === id)?.name ?? id;
  const cols: Column<Site>[] = [
    { key: "name", header: t("st.col.name"), sticky: true, cell: (s) => <div className="min-w-32"><span className="font-medium">{s.name}</span><p className="text-caption text-muted-foreground">{s.region}</p>{s.read_by === "workers" && s.workers === 0 ? <Badge tone="caution">{t("st.nobody")}</Badge> : null}</div> },
    { key: "by", header: t("st.col.readBy"), cell: (s) => <div>{t(`st.readBy.${s.read_by}`)}<p className="text-caption text-muted-foreground">{t(`sites.detail.${s.detail}`)}</p></div> },
    { key: "sources", header: t("st.col.sources"), hideBelow: "sm", cell: (s) => s.sources },
    { key: "workers", header: t("st.col.workers"), hideBelow: "sm", cell: (s) => s.workers },
    { key: "heard", header: t("st.col.heard"), hideBelow: "lg", cell: (s) => <Time value={s.heard_at} relativeToo /> },
    { key: "act", header: t("st.col.action"), cell: (s) => <span className="flex flex-wrap gap-2">
      {manage ? <Button size="sm" disabled={!s.revision} aria-label={`${t("st.edit")}: ${s.name}`} onClick={() => setForm({ site: s })}>{t("st.edit")}</Button> : null}
      {manage && !s.revision ? <span className="text-caption text-caution">{t("st.noRevision")}</span> : null}
      {can("services.manage") && s.read_by === "workers" ? <Button size="sm" aria-label={`${t("st.worker.add")}: ${s.name}`} onClick={() => setAdding(s)}>{t("st.worker.add")}</Button> : null}
      {s.read_by === "workers" ? <Button size="sm" variant="ghost" aria-label={t("st.cmd.showSite", { name: s.name })} onClick={() => setCommands({ name: s.name, opaque: s.detail === "opaque_names" })}>{t("st.cmd.show")}</Button> : null}
    </span> },
  ];
  const wcols: Column<Worker>[] = [
    { key: "name", header: t("st.w.col.name"), sticky: true, cell: (w) => <div className="min-w-32"><span className="font-medium">{w.name}</span><p className="text-caption text-muted-foreground">{siteName(w.site_id)}</p></div> },
    { key: "state", header: t("st.w.col.state"), cell: (w) => <div className="max-w-xs"><Badge tone={w.state === "connected" ? "good" : w.state === "lost" ? "bad" : "neutral"}>{t(`st.w.state.${w.state}`)}</Badge>{w.state === "lost" ? <p className="mt-1 text-caption text-muted-foreground">{t("st.w.lostHelp")}</p> : null}<p className="text-caption text-muted-foreground"><Time value={w.seen_at} relativeToo /></p></div> },
    { key: "host", header: t("st.w.col.host"), hideBelow: "sm", cell: (w) => <span className="[overflow-wrap:anywhere]">{w.host} · {w.version}</span> },
    { key: "load", header: t("st.w.col.load"), hideBelow: "md", cell: (w) => t("st.w.busy", { busy: w.busy, slots: w.slots }) },
    { key: "can", header: t("st.w.col.can"), hideBelow: "md", cell: (w) => <div>{w.changes ? t("st.w.changes") : t("st.w.readOnly")}<p className="text-caption text-muted-foreground">{(w.kinds ?? []).join(", ")}</p></div> },
  ];
  const refresh = () => qc.invalidateQueries({ queryKey: ["/api/v1/sites"] });
  return (
    <div className="grid gap-4">
      <PageHeader title={t("st.title")} intro={t("st.intro")} crumbs={[{ to: "/sources", label: t("st.back") }]} />
      {manage ? <div><Button variant="primary" onClick={() => setForm({})}><Plus className="size-4" aria-hidden />{t("sites.add")}</Button></div> : <NeedsRole permission="settings.manage" />}
      <Card>
        <DataTable rows={sites.data?.items ?? []} columns={cols} rowKey={(s) => s.id} caption={t("st.table")} loading={sites.isPending} error={sites.error} onRetry={() => sites.refetch()} empty={<EmptyState title={t("sites.empty")} />} />
      </Card>
      {listWorkers ? <Card>
        <CardHeader title={t("st.workers")} />
        <DataTable rows={workers.data?.items ?? []} columns={wcols} rowKey={(w) => w.id} caption={t("st.workers")} loading={workers.isPending} error={workers.error} onRetry={() => workers.refetch()} empty={<EmptyState title={t("st.workers.empty")}>{t("st.workers.emptyBody")}</EmptyState>} />
      </Card> : <NeedsRole permission="services.read" />}
      <p className="max-w-3xl text-caption text-muted-foreground">{t("st.limits")}</p>
      {form ? <SiteForm key={form.reload ?? 0} site={form.site} onReload={reloadSite} onClose={() => setForm(null)} onDone={async () => { toast(form.site ? t("st.saved") : t("sites.created")); setForm(null); await refresh(); }} /> : null}
      {adding ? <AddWorker site={adding} onClose={() => setAdding(null)} onDone={(name, value) => { setAdding(null); setToken({ name, value, opaque: adding.detail === "opaque_names" }); }} /> : null}
      <OneTimeSecret open={!!token} title={t("st.worker.token.title")} body={t("st.worker.token.body")} label={t("st.worker.token.label", { name: token?.name ?? "" })} value={token?.value ?? ""} onDone={() => { if (token) setCommands({ name: token.name, opaque: token.opaque }); setToken(null); void refresh(); }} />
      {commands !== null ? <Commands {...commands} onClose={() => setCommands(null)} /> : null}
    </div>
  );
}

function SiteForm({ site, onClose, onDone, onReload }: { site?: Site; onClose: () => void; onDone: () => Promise<void>; onReload: (id: string) => Promise<void> }) {
  const [name, setName] = useState(site?.name ?? "");
  const [region, setRegion] = useState(site?.region ?? "");
  const [detail, setDetail] = useState<Site["detail"]>(site?.detail ?? "full");
  const [readBy, setReadBy] = useState<Site["read_by"]>(site?.read_by ?? "server");
  return (
    <FormDialog title={site ? t("st.editTitle", { name: site.name }) : t("sites.add")} submitLabel={site ? t("action.save") : t("sites.add")} onClose={onClose}
      explain={(error) => site && error instanceof ApiError && error.status === 409 && error.code === "conflict" ? (
        <Banner tone="caution" title={t("st.conflict")} actions={<Button onClick={() => void onReload(site.id)}>{t("action.discardReload")}</Button>}>
          <InlineError error={error} />
          <p>{t("st.conflictBody")}</p>
        </Banner>
      ) : null}
      disabled={!name.trim() || (!!site && !site.revision)} onSubmit={async () => {
      const body = { name: name.trim(), region: region.trim(), read_by: readBy, detail: readBy === "workers" ? detail : "full" };
      if (site) await api.put(`/api/v1/sites/${site.id}`, { ...body, if_revision: site.revision });
      else await api.post("/api/v1/sites", body);
      await onDone();
    }}>
      <Field label={t("sites.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={120} />}</Field>
      <Field label={t("sites.region")}>{(p) => <Input {...p} value={region} onChange={(e) => setRegion(e.target.value)} maxLength={60} />}</Field>
      <Field label={t("st.readByLabel")}>{(p) => <Select {...p} value={readBy} onChange={(e) => setReadBy(e.target.value as Site["read_by"])}><option value="server">{t("st.readBy.server")}</option><option value="workers">{t("st.readBy.workers")}</option></Select>}</Field>
      {readBy === "workers" ? (
        <>
          <Field label={t("sites.detail")}>
            {(p) => <Select {...p} value={detail} onChange={(e) => setDetail(e.target.value as Site["detail"])}>
              <option value="full">{t("sites.detail.full")}</option>
              <option value="opaque_names">{t("sites.detail.opaque_names")}</option>
            </Select>}
          </Field>
          <Banner tone="info">{t("st.readByWorkersNote")}</Banner>
          {detail === "opaque_names" ? <Banner tone="caution">{t("st.opaque")}</Banner> : null}
        </>
      ) : null}
      {site && (site.read_by !== readBy || site.detail !== detail) ? <Banner tone="caution">{t("st.switch", { n: site.sources })}</Banner> : null}
    </FormDialog>
  );
}

function AddWorker({ site, onClose, onDone }: { site: Site; onClose: () => void; onDone: (name: string, token: string) => void }) {
  const [name, setName] = useState("");
  return (
    <FormDialog title={t("st.worker.title", { name: site.name })} submitLabel={t("st.worker.create")} onClose={onClose} disabled={!name.trim()} onSubmit={async () => {
      const out = await api.post<Schemas["Created"]>("/api/v1/services", { name: name.trim(), kind: "worker", site_id: site.id, attributes: {} });
      onDone(out.name, out.token);
    }}>
      <Field label={t("st.worker.name")} hint={t("st.worker.nameHint")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}</Field>
    </FormDialog>
  );
}

function Commands({ name, opaque, onClose }: WorkerSetup & { onClose: () => void }) {
  const c = workerCommands(window.location.origin, opaque);
  return (
    <Dialog open wide onClose={onClose} title={t("st.cmd.title", { name })} footer={<Button variant="primary" onClick={onClose}>{t("action.done")}</Button>}>
      <div className="grid gap-4">
        <p className="text-body">{t("st.cmd.intro")}</p>
        <p className="text-data text-muted-foreground">{t("st.cmd.allow")}</p>
        {opaque ? <>
          <Banner tone="caution">{t("st.cmd.keyNote")}</Banner>
          <SecretBlock label={t("st.cmd.key")} value="datactl names new-key --out ./names.key" />
        </> : null}
        <SecretBlock label={t("st.cmd.package")} value={c.package} />
        <p className="text-data text-muted-foreground">{t("st.cmd.versionNote")}</p>
        <SecretBlock label={t("st.cmd.compose")} value={c.compose} />
        <p className="text-data text-muted-foreground">{t("st.cmd.helmNote")}</p>
        <SecretBlock label={t("st.cmd.helm")} value={c.kubernetes} />
      </div>
    </Dialog>
  );
}
