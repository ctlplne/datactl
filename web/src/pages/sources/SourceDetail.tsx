import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, Navigate, Route, Routes, useParams } from "react-router-dom";
import { useSession } from "@/auth/session";
import { ConfirmDialog, Dialog } from "@/components/Dialog";
import { CopyButton, DataTable, LoadMore, StatusBadge, Time, type Column } from "@/components/data";
import { Banner, Denied, EmptyState, ErrorState, InlineError, NeedsRole, PageSkeleton } from "@/components/feedback";
import { PageHeader, Tabs } from "@/components/page";
import { ResponsiblePeople } from "@/pages/owners/ResponsiblePeople";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Field, ScrollRegion, Select, Textarea, linkButtonClass } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { duration } from "@/lib/format";
import { useGet, useList } from "@/lib/query";
import { t, tn } from "@/i18n";
import { fromSource, toInput, validateDraft, type Draft } from "./draft";
import { ConnectionSection, LoadSection, ScopeSection } from "./sections";
import { CheckPanel, CoverageChips, GrantList, ScanCounts, SourceFacts, type Scan, type Source } from "./shared";
import { ErrorWithFields } from "./SourceWizard";
import { useEffect } from "react";

const live = (s?: Scan) => s?.status === "queued" || s?.status === "running";

export function SourceDetail() {
  const { id = "" } = useParams();
  const { can } = useSession();
  const src = useGet<Source>(can("sources.read") ? `/api/v1/sources/${id}` : null, undefined, { refetchInterval: (d) => (d?.active_scan ? 3000 : false) });
  if (!can("sources.read")) return <Denied permission="sources.read" />;
  if (src.isPending) return <PageSkeleton />;
  if (src.error) return <ErrorState error={src.error} onRetry={() => src.refetch()} />;
  const s = src.data;
  return (
    <div>
      <PageHeader
        title={s.name}
        intro={`${s.kind} · ${s.environment}`}
        crumbs={[{ to: "/sources", label: t("source.back") }]}
        actions={<StatusBadge status={s.status} />}
      />
      <Tabs
        label={s.name}
        items={[
          { to: `/sources/${s.id}`, label: t("source.tab.overview"), end: true },
          { to: `/sources/${s.id}/scans`, label: t("source.tab.scans") },
          { to: `/sources/${s.id}/edit`, label: t("source.tab.settings") },
        ]}
      />
      <Routes>
        <Route index element={<Overview s={s} reload={() => src.refetch()} />} />
        <Route path="scans" element={<ScanHistory s={s} />} />
        <Route path="edit" element={<EditSource s={s} reload={() => src.refetch()} />} />
        <Route path="*" element={<Navigate to={`/sources/${s.id}`} replace />} />
      </Routes>
    </div>
  );
}

function Overview({ s, reload }: { s: Source; reload: () => void }) {
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const [statusAction, setStatusAction] = useState<"pause" | "activate" | "retire" | null>(null);
  const [scanOpen, setScanOpen] = useState(false);
  const [removal, setRemoval] = useState(false);
  const [check, setCheck] = useState<Schemas["CheckResult"] | null>(null);
  const [checking, setChecking] = useState(false);
  const [checkError, setCheckError] = useState<unknown>(null);
  const desc = useGet<Page<Schemas["Descriptor"]>>("/api/v1/connectors");
  const connector = desc.data?.items.find((c) => c.kind === s.kind);
  const manage = can("sources.manage");
  const retired = s.status === "retired";

  const runCheck = async () => {
    setChecking(true);
    setCheckError(null);
    try {
      setCheck(await api.post<Schemas["CheckResult"]>(`/api/v1/sources/${s.id}/check`));
      reload();
    } catch (e) {
      setCheckError(e);
    } finally {
      setChecking(false);
    }
  };
  const refresh = () => {
    reload();
    void qc.invalidateQueries({ queryKey: ["/api/v1/sources"] });
    void qc.invalidateQueries({ queryKey: [`/api/v1/sources/${s.id}/scans`] });
  };
  const alertCode = s.alert?.code;
  return (
    <div className="grid gap-5">
      <p className="text-body text-muted-foreground">{t(`source.status.${s.status as "draft"}`)}</p>
      <div className="flex flex-wrap gap-2">
        {manage && !retired ? (
          <Button onClick={runCheck} loading={checking}>
            {t("source.actions.check")}
          </Button>
        ) : null}
        {can("sources.scan") && !retired ? (
          <Button variant="primary" onClick={() => setScanOpen(true)} disabled={!!s.active_scan}>
            {t("source.actions.scan")}
          </Button>
        ) : null}
        {manage && !retired ? (
          <>
            {s.status === "active" ? <Button onClick={() => setStatusAction("pause")}>{t("source.actions.pause")}</Button> : <Button onClick={() => setStatusAction("activate")}>{t("source.actions.activate")}</Button>}
            <Link to={`/sources/${s.id}/edit`} className={linkButtonClass("secondary")}>
              {t("source.actions.edit")}
            </Link>
            <Button variant="destructive-outline" onClick={() => setStatusAction("retire")}>
              {t("source.actions.retire")}
            </Button>
          </>
        ) : null}
      </div>
      {!manage ? <NeedsRole permission="sources.manage" /> : null}
      {s.active_scan ? <LiveScan scan={s.active_scan} sourceId={s.id} onChange={refresh} /> : null}
      {alertCode ? (
        <Banner
          tone="bad"
          title={t(`source.alert.${alertCode}` as "source.alert.empty")}
          actions={
            alertCode === "mass_disappearance" && manage ? (
              <Button onClick={() => setRemoval(true)}>{t("source.confirmRemoval")}</Button>
            ) : undefined
          }
        >
          <p>{t(`source.alert.${alertCode}.body` as "source.alert.empty.body")}</p>
          {s.alert?.detail ? <p className="text-data text-muted-foreground">{s.alert.detail}</p> : null}
        </Banner>
      ) : null}
      <ResponsiblePeople type="source" id={s.id} name={s.name} />
      <Card>
        <CardHeader title={t("source.coverage")} description={t("coverage.help")} />
        <CardBody className="grid gap-4">
          <CoverageChips counts={s.counts} />
          {s.counts && s.counts.objects > 0 ? (
            <div className="grid gap-2 text-data">
              {Object.keys(s.counts.tiers).length ? (
                <p>
                  {t("source.coverage.tiers")}:{" "}
                  {Object.entries(s.counts.tiers).map(([k, n]) => (
                    <Link key={k} to={`/explore?view=objects&source=${s.id}&tier=${k}`} className="mr-3 text-primary underline-offset-2 hover:underline">
                      {t(`tier.${k as "public"}`)}: {n}
                    </Link>
                  ))}
                </p>
              ) : null}
              {s.counts.unowned ? <p>{t("source.coverage.unowned")}: {s.counts.unowned}</p> : null}
              <p>
                <Link to={`/explore?view=objects&source=${s.id}`} className="font-medium text-primary underline-offset-2 hover:underline">
                  {t("source.coverage.link")}
                </Link>
              </p>
            </div>
          ) : null}
        </CardBody>
      </Card>
      {check ? <CheckPanel result={check} checkedAt={s.checked_at} /> : null}
      {checkError ? <InlineError error={checkError} /> : null}
      {!check && s.check ? (
        <Card>
          <CardHeader level={3} title={t("check.title")} description={s.checked_at ? t("check.when", { when: new Date(s.checked_at).toLocaleString() }) : undefined} />
          <CardBody>
            <Badge tone={s.check_ok ? "good" : "caution"}>{s.check_ok ? t("sources.health.ok") : t("sources.health.bad")}</Badge>
            {s.check.missing?.length ? (
              <ul className="mt-3 list-disc pl-5 text-data">
                {s.check.missing.map((m) => (
                  <li key={m}>{m}</li>
                ))}
              </ul>
            ) : null}
            {s.check.warnings?.length ? (
              <ul className="mt-3 list-disc pl-5 text-data text-muted-foreground">
                {s.check.warnings.map((m) => (
                  <li key={m}>{m}</li>
                ))}
              </ul>
            ) : null}
          </CardBody>
        </Card>
      ) : null}
      {can("changes.read") && !retired ? <ChangeAccount sourceId={s.id} /> : null}
      <Card>
        <CardHeader title={t("source.facts")} />
        <CardBody>
          <SourceFacts s={s} />
        </CardBody>
      </Card>
      {connector ? (
        <Card>
          <CardHeader title={t("check.grants")} description={t("check.grantsHelp")} />
          <CardBody>
            <GrantList permissions={connector.permissions} />
          </CardBody>
        </Card>
      ) : null}
      <ScanDialog s={s} open={scanOpen} onClose={() => setScanOpen(false)} onStarted={() => { toast(t("source.scan.started")); refresh(); }} />
      <StatusDialog s={s} action={statusAction} onClose={() => setStatusAction(null)} onDone={(st) => { toast(t("source.status.done", { status: t(`status.${st as "active"}`) })); refresh(); }} />
      <RemovalDialog s={s} open={removal} onClose={() => setRemoval(false)} onDone={(n) => { toast(t("source.confirmRemoval.done", { n })); refresh(); }} />
    </div>
  );
}

/** Progress of a scan that is queued or running. It polls, announces changes politely and survives a page refresh because the server reports the active scan. */
export function LiveScan({ scan, sourceId, onChange }: { scan: Scan; sourceId: string; onChange: () => void }) {
  const { can } = useSession();
  const toast = useToast();
  const q = useGet<Scan>(`/api/v1/scans/${scan.id}`, undefined, { refetchInterval: (d) => (live(d ?? scan) ? 2000 : false) });
  const s = q.data ?? scan;
  const [cancel, setCancel] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const done = !live(s);
  useEffect(() => {
    if (done) onChange();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [done]);
  const counts = s.counts as Record<string, unknown>;
  const listed = typeof counts.listed === "number" ? counts.listed : 0;
  const inspected = counts.inspected ? Object.values(counts.inspected as Record<string, number>).reduce((a, b) => a + b, 0) : 0;
  return (
    <Card>
      <CardHeader
        title={t("scan.progress")}
        actions={
          can("sources.scan") && !done ? (
            <Button variant="destructive-outline" size="sm" onClick={() => setCancel(true)}>
              {t("scan.cancel")}
            </Button>
          ) : null
        }
      />
      <CardBody className="grid gap-3">
        <p role="status" className="flex flex-wrap items-center gap-2 text-body font-medium">
          <StatusBadge status={s.status} />
          {t(`scan.state.${s.status}`)}
          <span className="sr-only">{t("scan.live", { state: t(`scan.state.${s.status}`), listed, inspected })}</span>
        </p>
        <div className="h-2 overflow-hidden rounded-full bg-muted" aria-hidden>
          <div className={s.status === "queued" ? "h-full w-1/6 bg-muted-foreground" : "h-full w-full bg-primary motion-safe:animate-pulse"} />
        </div>
        <ScanCounts counts={counts} />
        <p className="text-caption text-muted-foreground">
          {s.started_at ? <>{t("scan.started")}: <Time value={s.started_at} /> · {duration(s.started_at, s.finished_at)} · </> : null}
          {s.heartbeat_at ? <>{t("scan.heartbeat", { when: "" })}<Time value={s.heartbeat_at} relativeToo /></> : null}
        </p>
        {err ? <InlineError error={err} /> : null}
      </CardBody>
      <ConfirmDialog
        open={cancel}
        onClose={() => setCancel(false)}
        title={t("scan.cancel.title")}
        body={t("scan.cancel.body")}
        confirmLabel={t("scan.cancel.confirm")}
        destructive
        loading={busy}
        onConfirm={async () => {
          setBusy(true);
          try {
            await api.post(`/api/v1/scans/${s.id}/cancel`);
            toast(t("scan.cancelled"));
            setCancel(false);
            await q.refetch();
            onChange();
          } catch (e) {
            setErr(e);
            setCancel(false);
          } finally {
            setBusy(false);
          }
        }}
      />
      <span hidden>{sourceId}</span>
    </Card>
  );
}

function ScanDialog({ s, open, onClose, onStarted }: { s: Source; open: boolean; onClose: () => void; onStarted: () => void }) {
  const [kind, setKind] = useState<Schemas["StartScanRequest"]["kind"]>("full");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={t("source.actions.scan")}
      footer={
        <>
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          <Button
            variant="primary"
            loading={busy}
            onClick={async () => {
              setBusy(true);
              setErr(null);
              try {
                await api.post(`/api/v1/sources/${s.id}/scans`, { kind });
                onClose();
                onStarted();
              } catch (e) {
                setErr(e);
              } finally {
                setBusy(false);
              }
            }}
          >
            {t("source.scan.start")}
          </Button>
        </>
      }
    >
      <div className="grid gap-4">
        <p className="text-body">{t("source.scan.onlyOne")}</p>
        <Field label={t("source.scan.kind")}>
          {(p) => (
            <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
              {(s.changes_at ? (["full", "changes", "discovery", "access", "content"] as const) : (["full", "discovery", "access", "content"] as const)).map((k) => (
                <option key={k} value={k}>
                  {t(`source.scan.kind.${k}`)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        {s.read_mode === "metadata" && (kind === "full" || kind === "content") ? <Banner tone="caution">{t("source.scan.noContent")}</Banner> : null}
        {err instanceof ApiError && err.code === "scan_running" ? <Banner tone="caution">{t("source.scan.running")}</Banner> : <InlineError error={err} />}
      </div>
    </Dialog>
  );
}

function StatusDialog({ s, action, onClose, onDone }: { s: Source; action: "pause" | "activate" | "retire" | null; onClose: () => void; onDone: (status: string) => void }) {
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setReason("");
    setErr(null);
  }, [action]);
  if (!action) return null;
  const target = action === "pause" ? "paused" : action === "activate" ? "active" : "retired";
  // The server refuses to activate a source whose last check was not clean; say so before it is tried.
  const needsCheck = action === "activate" && s.check_ok !== true;
  return (
    <ConfirmDialog
      open
      onClose={onClose}
      title={t(`source.status.title.${action}`)}
      body={t(`source.status.body.${action}`)}
      confirmLabel={t(`source.actions.${action}`)}
      destructive={action === "retire"}
      loading={busy}
      confirmDisabled={needsCheck}
      error={needsCheck ? <Banner tone="caution">{t("source.activate.needsCheck")}</Banner> : <InlineError error={err} />}
      onConfirm={async () => {
        if (needsCheck) return;
        if (!reason.trim()) {
          setErr(new Error(t("source.status.reason")));
          return;
        }
        setBusy(true);
        try {
          await api.post(`/api/v1/sources/${s.id}/status`, { status: target, reason: reason.trim() });
          onClose();
          onDone(target);
        } catch (e) {
          setErr(e);
        } finally {
          setBusy(false);
        }
      }}
    >
      <Field label={t("source.status.reason")} hint={t("source.status.reasonHint")}>
        {(p) => <Textarea {...p} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />}
      </Field>
    </ConfirmDialog>
  );
}

function RemovalDialog({ s, open, onClose, onDone }: { s: Source; open: boolean; onClose: () => void; onDone: (n: number) => void }) {
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  return (
    <ConfirmDialog
      open={open}
      onClose={onClose}
      title={t("source.confirmRemoval.title")}
      body={t("source.confirmRemoval.body")}
      confirmLabel={t("source.confirmRemoval")}
      destructive
      loading={busy}
      error={<InlineError error={err} />}
      onConfirm={async () => {
        setBusy(true);
        try {
          const r = await api.post<Schemas["SourceRemoval"]>(`/api/v1/sources/${s.id}/confirm-removal`, { reason: reason.trim() });
          onClose();
          onDone(r.objects);
        } catch (e) {
          setErr(e);
        } finally {
          setBusy(false);
        }
      }}
    >
      <Field label={t("source.confirmRemoval.reason")}>{(p) => <Textarea {...p} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={200} />}</Field>
    </ConfirmDialog>
  );
}

function ScanHistory({ s }: { s: Source }) {
  const list = useList<Scan>(`/api/v1/sources/${s.id}/scans`, {}, { refetchInterval: s.active_scan ? 3000 : false });
  const cols: Column<Scan>[] = [
    { key: "started", header: t("scan.history.col.started"), sticky: true, cell: (x) => <Time value={x.started_at ?? x.created_at} /> },
    { key: "kind", header: t("scan.history.col.kind"), cell: (x) => t(`scan.kind.${x.kind}`) },
    {
      key: "status",
      header: t("scan.history.col.status"),
      cell: (x) => (
        <div>
          <StatusBadge status={x.status} />
          {typeof (x.counts as Record<string, unknown>).access_incomplete === "string" ? <p className="mt-1 max-w-xs text-caption text-caution">{t("scan.accessGap")}: {String((x.counts as Record<string, unknown>).access_incomplete)}</p> : null}
          {x.error ? <p className="mt-1 max-w-xs text-caption text-muted-foreground">{x.error.code === "host_refused" ? `${x.error.detail} ${t("host.refused")}` : x.error.code === "incomplete_coverage" ? t("scan.error.incomplete_coverage") : `${t("scan.error", { code: x.error.code })} ${x.error.detail}`}</p> : null}
        </div>
      ),
    },
    {
      key: "counts",
      header: t("scan.history.col.counts"),
      hideBelow: "md",
      cell: (x) => {
        const c = x.counts as Record<string, unknown>;
        return <span className="text-data tabular-nums">{typeof c.listed === "number" ? tn("coverage.objects", c.listed) : ""}{typeof c.findings_added === "number" ? ` · ${c.findings_added} ${t("scan.count.findings").toLowerCase()}` : ""}</span>;
      },
    },
    { key: "by", header: t("scan.history.col.by"), hideBelow: "lg", cell: (x) => t(`scan.trigger.${x.trigger as "manual"}`) },
  ];
  return (
    <Card>
      <DataTable
        rows={list.items}
        columns={cols}
        rowKey={(x) => x.id}
        caption={t("scan.history")}
        loading={list.isPending}
        error={list.error}
        onRetry={() => list.refetch()}
        empty={<EmptyState title={t("scan.history.empty")}>{t("scan.history.emptyBody")}</EmptyState>}
        footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
      />
    </Card>
  );
}

function EditSource({ s, reload }: { s: Source; reload: () => void }) {
  const { can } = useSession();
  const toast = useToast();
  const qc = useQueryClient();
  const connectors = useGet<Page<Schemas["Descriptor"]>>("/api/v1/connectors");
  const sites = useGet<Page<Schemas["Site"]>>("/api/v1/sites");
  const desc = connectors.data?.items.find((c) => c.kind === s.kind);
  const [draft, setDraft] = useState<Draft>(() => fromSource(s));
  const [tried, setTried] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [conflict, setConflict] = useState(false);
  const [initialised, setInitialised] = useState(false);
  useEffect(() => {
    if (desc && !initialised) {
      setDraft(fromSource(s, desc));
      setInitialised(true);
    }
  }, [desc, initialised, s]);
  if (!can("sources.manage")) return <NeedsRole permission="sources.manage" />;
  if (s.status === "retired") return <Banner tone="caution">{t("edit.retired")}</Banner>;
  if (!desc) return connectors.error ? <ErrorState error={connectors.error} onRetry={() => connectors.refetch()} /> : <PageSkeleton />;
  const problems = validateDraft(draft, desc, true);
  const save = async () => {
    if (Object.keys(problems.connect).length || Object.keys(problems.load).length) return setTried(true);
    setBusy(true);
    setError(null);
    setConflict(false);
    try {
      const out = await api.put<Source>(`/api/v1/sources/${s.id}`, toInput(draft));
      setDraft((d) => ({ ...d, version: out.version }));
      toast(t("edit.saved"));
      void qc.invalidateQueries({ queryKey: ["/api/v1/sources"] });
      reload();
    } catch (e) {
      if (e instanceof ApiError && e.code === "version_conflict") setConflict(true);
      else setError(e);
    } finally {
      setBusy(false);
    }
  };
  // A conflict keeps what the person typed. Loading the newest version only moves the version number
  // forward, so that the next save is accepted; they can see the stored values in the other tabs.
  const loadCurrent = async () => {
    try {
      const fresh = await api.get<Source>(`/api/v1/sources/${s.id}`);
      setDraft((d) => ({ ...d, version: fresh.version }));
      setConflict(false);
      toast(t("edit.conflictLoaded"));
      reload();
    } catch (e) {
      setError(e);
    }
  };
  return (
    <div className="grid gap-6">
      <p className="text-body text-muted-foreground">{t("edit.intro")}</p>
      <p className="text-data text-muted-foreground">{t("edit.kindFixed")}</p>
      <Card>
        <CardBody className="grid gap-8">
          <ConnectionSection desc={desc} draft={draft} set={(fn) => setDraft(fn)} problems={tried ? problems.connect : {}} sites={sites.data?.items ?? []} secretStates={s.secrets} lockedKind />
          <ScopeSection desc={desc} draft={draft} set={(fn) => setDraft(fn)} />
          <LoadSection draft={draft} set={(fn) => setDraft(fn)} problems={tried ? problems.load : {}} />
          {conflict ? (
            <Banner tone="caution" title={t("edit.conflictTitle")} actions={<Button onClick={loadCurrent}>{t("edit.conflictLoad")}</Button>}>
              <p>{t("edit.conflictBody")}</p>
            </Banner>
          ) : null}
          {error ? <ErrorWithFields error={error} /> : null}
          <div className="flex justify-end">
            <Button variant="primary" onClick={save} loading={busy} disabled={conflict}>
              {t("edit.save")}
            </Button>
          </div>
        </CardBody>
      </Card>
    </div>
  );
}

/** The account that makes approved changes, apart from the one that scans: what it can do, the script that creates it, and a test. */
function ChangeAccount({ sourceId }: { sourceId: string }) {
  const q = useGet<Schemas["ChangeReadiness"]>(`/api/v1/sources/${sourceId}/change-account`);
  const scripts = [...new Set((q.data?.kinds ?? []).map((k) => k.script).filter((x): x is string => !!x))];
  return (
    <Card>
      <CardHeader title={t("ca.title")} description={t("ca.intro")} actions={<Button size="sm" onClick={() => q.refetch()} loading={q.isFetching}>{t("ca.test")}</Button>} />
      <CardBody className="grid gap-4">
        {q.isPending ? <p role="status" className="text-data text-muted-foreground">{t("app.loading")}</p> : null}
        {q.error ? <InlineError error={q.error} /> : null}
        {q.data ? (
          <>
            <Banner tone={q.data.possible ? "good" : "caution"} title={q.data.possible ? t("ca.ready") : t("ca.notReady")}>
              {q.data.identity ? <p>{t("ca.identity", { identity: q.data.identity })}</p> : null}
              {q.data.problem ? <p>{t("ca.problem", { problem: q.data.problem })}</p> : null}
              <p className="text-data text-muted-foreground">{t("ca.tested", { when: new Date(q.data.checked_at).toLocaleString() })}</p>
            </Banner>
            {q.data.kinds.length ? (
              <div>
                <h3 className="text-data font-semibold">{t("ca.kinds")}</h3>
                <ul className="mt-1 grid gap-2">{q.data.kinds.map((k) => <li key={k.id} className="text-data"><span className="font-medium">{k.title}</span><span className="block text-muted-foreground">{k.why}</span></li>)}</ul>
              </div>
            ) : null}
            {scripts.map((sc, i) => (
              <div key={i}>
                <h3 className="text-data font-semibold">{t("ca.script")}</h3>
                <p className="mb-1 text-caption text-muted-foreground">{t("ca.scriptHelp")}</p>
                <ScrollRegion as="pre" label={t("ca.script")} className="max-h-72 overflow-auto rounded-control border border-border bg-muted p-3 font-mono text-caption whitespace-pre">{sc}</ScrollRegion>
                <div className="mt-2"><CopyButton value={sc} /></div>
              </div>
            ))}
            <p className="text-data text-muted-foreground">{t("ca.steps")}</p>
          </>
        ) : null}
      </CardBody>
    </Card>
  );
}
