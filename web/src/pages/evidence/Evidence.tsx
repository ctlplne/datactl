import { useQueryClient } from "@tanstack/react-query";
import { Download, Plus } from "lucide-react";
import { useState } from "react";
import { Link, Route, Routes, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { CopyButton, DataTable, DefinitionList, LoadMore, Time, type Column } from "@/components/data";
import { Banner, Denied, EmptyState, ErrorState, NeedsRole, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { PageHeader, Tabs } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input, Mono, RadioOption, ScrollRegion, linkButtonClass } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { SigningKeys } from "@/components/SigningKeys";
import { evidenceScope, verifyCommand } from "@/lib/evidence";
import { formatBytes, formatNumber } from "@/lib/format";
import { useGet, useList } from "@/lib/query";
import { t, tn } from "@/i18n";

type Export = Schemas["EvidenceExport"];

export function Evidence() {
  const { can } = useSession();
  if (!can("evidence.export")) return <Denied permission="evidence.export" />;
  return (
    <Routes>
      <Route index element={<Shellp><Bundles /></Shellp>} />
      <Route path="keys" element={<Shellp><SigningKeys /></Shellp>} />
      <Route path="check" element={<Shellp><Check /></Shellp>} />
      <Route path=":id" element={<BundleDetail />} />
    </Routes>
  );
}

function Shellp({ children }: { children: React.ReactNode }) {
  return (
    <div>
      <PageHeader title={t("ev.title")} intro={t("ev.intro")} />
      <Tabs
        label={t("ev.nav")}
        items={[
          { to: "/evidence", label: t("ev.tab.bundles"), end: true },
          { to: "/evidence/keys", label: t("ev.tab.keys") },
          { to: "/evidence/check", label: t("ev.tab.check") },
        ]}
      />
      {children}
    </div>
  );
}

export function BuildBadge({ state }: { state: string }) {
  const tone = state === "ready" ? "good" : state === "failed" ? "bad" : state === "expired" ? "neutral" : "info";
  return <Badge tone={tone}>{t(`ev.state.${state as "ready"}`)}</Badge>;
}

function ScopeText({ e }: { e: Export }) {
  const s = evidenceScope(e.scope);
  return <>{s.kind === "changes" ? tn("ev.scope.changes", s.n) : s.from ? t("ev.scope.range", { from: new Date(s.from).toLocaleDateString(), to: s.to ? new Date(s.to).toLocaleDateString() : t("ev.scope.now") }) : t("ev.scope.rangeOpen", { to: s.to ? new Date(s.to).toLocaleDateString() : t("ev.scope.now") })}</>;
}

function Bundles() {
  const list = useList<Export>("/api/v1/evidence/exports", {}, { refetchInterval: 5000 });
  const [asking, setAsking] = useState(false);
  const cols: Column<Export>[] = [
    {
      key: "asked",
      header: t("ev.col.asked"),
      sticky: true,
      cell: (e) => (
        <div className="min-w-40">
          <Link to={`/evidence/${e.id}`} className="font-medium text-primary underline-offset-2 hover:underline"><Time value={e.requested_at} /></Link>
          <p className="text-caption text-muted-foreground">{e.include_names ? t("ev.names") : t("ev.noNames")}{e.restricted ? ` · ${t("ev.restricted")}` : ""}</p>
        </div>
      ),
    },
    { key: "scope", header: t("ev.col.scope"), hideBelow: "sm", cell: (e) => <ScopeText e={e} /> },
    { key: "state", header: t("ev.col.state"), cell: (e) => <BuildBadge state={e.state} /> },
    { key: "size", header: t("ev.col.size"), hideBelow: "md", cell: (e) => (e.state === "ready" ? formatBytes(e.size_bytes) : "") },
    { key: "exp", header: t("ev.col.expires"), hideBelow: "lg", cell: (e) => <Time value={e.expires_at} /> },
    {
      key: "act",
      header: t("ev.col.action"),
      cell: (e) => (
        <div className="flex flex-wrap gap-2">
          {e.state === "ready" ? <a href={`/api/v1/evidence/exports/${e.id}/download`} className={linkButtonClass("secondary", "sm")}><Download className="size-4" aria-hidden />{t("ev.download")}</a> : null}
          <Link to={`/evidence/${e.id}`} className={linkButtonClass("ghost", "sm")}>{t("ev.open")}</Link>
        </div>
      ),
    },
  ];
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-body text-muted-foreground">{t("ev.new.limits")}</p>
        <Button variant="primary" onClick={() => setAsking(true)}><Plus className="size-4" aria-hidden />{t("ev.ask")}</Button>
      </div>
      <Card>
        <DataTable rows={list.items} columns={cols} rowKey={(e) => e.id} caption={t("ev.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("ev.empty")}>{t("ev.emptyBody")}</EmptyState>} footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} />
      </Card>
      {asking ? <AskDialog onClose={() => setAsking(false)} /> : null}
    </div>
  );
}

function AskDialog({ onClose }: { onClose: () => void }) {
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const changes = useGet<Page<Schemas["Change"]>>(can("changes.read") ? "/api/v1/changes" : null, { limit: 100 });
  const [kind, setKind] = useState<"range" | "changes">("range");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [names, setNames] = useState(false);
  const fromIso = from ? new Date(`${from}T00:00:00`).toISOString() : undefined;
  const toIso = to ? new Date(`${to}T23:59:59`).toISOString() : undefined;
  const rangeBad = !!fromIso && !!toIso && fromIso >= toIso;
  return (
    <FormDialog
      wide
      title={t("ev.new.title")}
      submitLabel={t("ev.new.submit")}
      onClose={onClose}
      disabled={(kind === "range" && rangeBad) || (kind === "changes" && !picked.length)}
      onSubmit={async () => {
        const scope = kind === "range" ? { kind, ...(fromIso ? { from: fromIso } : {}), ...(toIso ? { to: toIso } : {}) } : { kind, changes: picked };
        await api.post("/api/v1/evidence/exports", { scope, ...(names ? { include_names: true } : {}) });
        await qc.invalidateQueries({ queryKey: ["/api/v1/evidence/exports"] });
        toast(t("ev.new.done"));
        onClose();
      }}
    >
      <p className="text-body text-muted-foreground">{t("ev.new.intro")}</p>
      <fieldset className="grid gap-2">
        <legend className="text-data font-medium">{t("ev.new.kind")}</legend>
        <RadioOption name="kind" title={t("ev.new.range")} checked={kind === "range"} onChange={() => setKind("range")} />
        <RadioOption name="kind" title={t("ev.new.changes")} help={t("ev.new.changesHelp")} checked={kind === "changes"} onChange={() => setKind("changes")} />
      </fieldset>
      {kind === "range" ? (
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("ev.new.from")} hint={t("ev.new.fromHint")}>{(p) => <Input {...p} type="date" value={from} onChange={(e) => setFrom(e.target.value)} />}</Field>
          <Field label={t("ev.new.to")} hint={t("ev.new.toHint")} error={rangeBad ? t("ev.new.rangeBad") : undefined}>{(p) => <Input {...p} type="date" value={to} onChange={(e) => setTo(e.target.value)} />}</Field>
        </div>
      ) : (
        <fieldset className="grid gap-2">
          <legend className="text-data font-medium">{t("ev.new.pick")}</legend>
          {!picked.length ? <p className="text-caption text-muted-foreground">{t("ev.new.needChange")}</p> : null}
          <ScrollRegion label={t("ev.new.pick")} className="max-h-60 overflow-y-auto rounded-control border border-border p-2">
            {(changes.data?.items ?? []).length ? (
              <ul className="grid gap-1">
                {changes.data?.items.map((c) => (
                  <li key={c.id}><Checkbox label={c.title} hint={t(`chg.state.${c.state}`)} checked={picked.includes(c.id)} onChange={(e) => setPicked(e.target.checked ? [...picked, c.id] : picked.filter((x) => x !== c.id))} /></li>
                ))}
              </ul>
            ) : <p className="p-2 text-data text-muted-foreground">{t("ev.new.pickNone")}</p>}
          </ScrollRegion>
        </fieldset>
      )}
      <div className="grid gap-1">
        <Checkbox label={t("ev.new.names")} hint={t("ev.new.namesHelp")} checked={names} disabled={!can("users.read")} onChange={(e) => setNames(e.target.checked)} />
        {!can("users.read") ? <NeedsRole permission="users.read" /> : null}
      </div>
      {names ? <Banner tone="caution">{t("ev.d.personal")}</Banner> : null}
    </FormDialog>
  );
}

function BundleDetail() {
  const { id = "" } = useParams();
  const q = useGet<Export>(`/api/v1/evidence/exports/${id}`, undefined, { refetchInterval: (d) => (!d || d.state === "queued" || d.state === "building" ? 3000 : false) });
  if (q.isPending) return <PageSkeleton />;
  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const e = q.data as Export;
  const cmd = verifyCommand(e.id);
  const fileCols: Column<Schemas["EvidenceFile"]>[] = [
    { key: "name", header: t("ev.d.file"), sticky: true, cell: (f) => <Mono>{f.name}</Mono> },
    { key: "records", header: t("ev.d.records"), align: "right", cell: (f) => formatNumber(f.records) },
    { key: "size", header: t("ev.d.fileSize"), align: "right", cell: (f) => formatBytes(f.size) },
  ];
  return (
    <div className="grid gap-5">
      <PageHeader title={t("ev.d.title", { id: e.id })} intro={<ScopeText e={e} />} crumbs={[{ to: "/evidence", label: t("ev.back") }]} actions={<BuildBadge state={e.state} />} />
      <Banner tone={e.state === "ready" ? "good" : e.state === "failed" ? "bad" : e.state === "expired" ? "caution" : "info"} title={t(`ev.state.${e.state}`)}>
        <p>{t(`ev.stateHelp.${e.state}`)}</p>
        {e.problem ? <p>{t("ev.d.problem")}: {e.problem}</p> : null}
      </Banner>
      {e.include_names ? <Banner tone="caution">{t("ev.d.personal")}</Banner> : null}
      {e.restricted ? <Banner tone="info">{t("ev.d.restricted")}</Banner> : null}
      <Card>
        <CardHeader title={t("ev.d.build")} actions={e.state === "ready" ? <a href={`/api/v1/evidence/exports/${e.id}/download`} className={linkButtonClass("primary")}><Download className="size-4" aria-hidden />{t("ev.download")}</a> : undefined} />
        <CardBody>
          <DefinitionList
            items={[
              { term: t("ev.d.asker"), detail: <Mono>{e.requested_by}</Mono> },
              { term: t("ev.col.asked"), detail: <Time value={e.requested_at} /> },
              { term: t("ev.d.built"), detail: <Time value={e.built_at} /> },
              { term: t("ev.col.expires"), detail: <Time value={e.expires_at} /> },
              { term: t("ev.d.size"), detail: e.state === "ready" ? formatBytes(e.size_bytes) : "-" },
              { term: t("ev.d.downloads"), detail: formatNumber(e.downloads) },
              { term: t("ev.d.digest"), detail: e.digest ? <><Mono className="break-all">{e.digest}</Mono><span className="block text-caption text-muted-foreground">{t("ev.d.digestHelp")}</span></> : "-" },
            ]}
          />
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("ev.d.inside")} />
        <CardBody className="p-0">
          <DataTable rows={e.files} columns={fileCols} rowKey={(f) => f.name} caption={t("ev.d.files")} empty={<p className="p-5 text-data text-muted-foreground">{t("ev.d.insideNone")}</p>} />
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("ev.d.gaps")} description={t("ev.d.gapsHelp")} />
        <CardBody>
          {e.gaps.length ? (
            <ul className="grid gap-2">
              {e.gaps.map((g, i) => (
                <li key={i} className="rounded-control border border-border p-3 text-data">
                  <p className="font-medium">{String(g.detail ?? "")}</p>
                  <p className="text-caption text-muted-foreground">{t("ev.d.gapCode", { code: String(g.code ?? "") })}</p>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-data text-muted-foreground">{e.state === "ready" ? t("ev.d.gapsNone") : t("ev.d.insideNone")}</p>
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("ev.d.next")} />
        <CardBody className="grid gap-3">
          <ol className="list-decimal pl-5 text-body"><li>{t("ev.d.next1")}</li><li>{t("ev.d.next2")}</li></ol>
          <p className="text-data font-medium">{t("ev.d.command")}</p>
          <ScrollRegion as="pre" label={t("ev.d.command")} className="overflow-x-auto rounded-control bg-muted p-3 font-mono text-data">{cmd}</ScrollRegion>
          <div><CopyButton value={cmd} /></div>
          <p className="text-caption text-muted-foreground">{t("ev.d.keysFile")} <Link to="/evidence/keys" className="text-primary underline underline-offset-2">{t("ev.tab.keys")}</Link></p>
        </CardBody>
      </Card>
    </div>
  );
}

function Check() {
  const cmd = verifyCommand("bundle");
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("ev.c.intro")}</p>
      <Card>
        <CardHeader title={t("ev.c.cmd")} />
        <CardBody className="grid gap-3">
          <ScrollRegion as="pre" label={t("ev.c.cmd")} className="overflow-x-auto rounded-control bg-muted p-3 font-mono text-data">{cmd}</ScrollRegion>
          <div><CopyButton value={cmd} /></div>
          <p className="text-data font-medium">{t("ev.c.cmdKeys")}</p>
          <ScrollRegion as="pre" label={t("ev.c.cmdKeys")} className="overflow-x-auto rounded-control bg-muted p-3 font-mono text-data">{`${cmd} --checkpoint kept.checkpoint`}</ScrollRegion>
        </CardBody>
      </Card>
      <Card>
        <CardHeader title={t("ev.c.verdicts")} />
        <CardBody><ul className="grid gap-2 text-body"><li>{t("ev.c.v0")}</li><li>{t("ev.c.v2")}</li><li>{t("ev.c.v1")}</li><li>{t("ev.c.v3")}</li></ul></CardBody>
      </Card>
      <Card>
        <CardHeader title={t("ev.c.notProve")} />
        <CardBody><ul className="list-disc pl-5 text-body"><li>{t("ev.c.np1")}</li><li>{t("ev.c.np2")}</li><li>{t("ev.c.np3")}</li><li>{t("ev.c.np4")}</li></ul></CardBody>
      </Card>
    </div>
  );
}
