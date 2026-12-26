import { useState } from "react";
import { useSession } from "@/auth/session";
import { DataTable, Time, type Column } from "@/components/data";
import { Dialog } from "@/components/Dialog";
import { Banner, ErrorState, InlineError, NeedsRole, PageSkeleton } from "@/components/feedback";
import { SealedName } from "@/components/SealedName";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Field, Input, Textarea } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { factorNames } from "@/lib/exposure";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";

type Version = Schemas["ExposureWeightsVersion"];

function VersionDetails({ version, onClose }: { version: Version; onClose: () => void }) {
  // Version zero is built in. Only saved versions have a preview endpoint.
  const q = useGet<Version>(version.version ? `/api/v1/exposure-weights/${version.version}` : null);
  const data = q.data ?? version;
  const preview = data.preview;
  return (
    <Dialog open wide onClose={onClose} title={t("xp.w.details", { v: data.version })} footer={<Button onClick={onClose}>{t("action.done")}</Button>}>
      <div className="grid gap-4 text-data">
        {data.reason ? <p>{data.reason}</p> : null}
        {data.activated_by ? <p>{t("xp.w.activatedBy", { by: data.activated_by })} <Time value={data.activated_at} /></p> : null}
        <dl className="grid gap-2 sm:grid-cols-2">
          {factorNames.map((n) => <div key={n} className="flex justify-between gap-2"><dt>{t(`xp.factor.${n}`)}</dt><dd className="tabular-nums">{data.weights[n] ?? "—"}</dd></div>)}
        </dl>
        {version.version && q.isPending ? <PageSkeleton /> : null}
        {q.error ? <ErrorState error={q.error} onRetry={() => q.refetch()} /> : null}
        {preview ? <>
          <p>{t("xp.w.savedResult", { v: data.based_on, higher: preview.higher, lower: preview.lower, unchanged: preview.unchanged })}</p>
          <PreviewRanks preview={preview} />
        </> : null}
      </div>
    </Dialog>
  );
}

function PreviewRanks({ preview }: { preview: Schemas["ExposurePreview"] }) {
  return <>
    {preview.limited ? <p className="text-data text-caution">{t("xp.w.limited")}</p> : null}
    {preview.top?.length ? (
      <div>
        <h3 className="text-data font-semibold">{t("xp.w.top")}</h3>
        <ol className="text-data">{preview.top.map((m) => (
          <li key={m.object_id}>
            {t("xp.w.topLine", { position: m.position, score: m.score, was: m.was ?? "—", previous: m.previous })}{" "}
            {m.path ? <SealedName name={m.path} /> : t("xp.w.unavailable")}
          </li>
        ))}</ol>
      </div>
    ) : null}
  </>;
}

export function Weights() {
  const q = useGet<Page<Version>>("/api/v1/exposure-weights");
  const [conflict, setConflict] = useState(false);
  if (q.isPending) return <PageSkeleton />;
  if (q.error && !q.data) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const items = q.data?.items ?? [];
  const active = items.find((v) => v.active);
  return <>
    {conflict ? <Banner tone="caution">{t("xp.w.conflict")}</Banner> : null}
    <Editor key={active?.version ?? 0} versions={items} active={active} reload={(stale = false) => {
      setConflict(stale);
      void q.refetch();
    }} />
  </>;
}

function Editor({ versions, active, reload }: { versions: Version[]; active?: Version; reload: (stale?: boolean) => void }) {
  const { can } = useSession();
  const toast = useToast();
  const [values, setValues] = useState<Record<string, string>>(() => Object.fromEntries(factorNames.map((n) => [n, String((active?.weights as Record<string, number> | undefined)?.[n] ?? 0)])));
  const [reason, setReason] = useState("");
  const [preview, setPreview] = useState<Version | null>(null);
  const [view, setView] = useState<Version | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setErr(null);
    try {
      await fn();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const cols: Column<Version>[] = [
    { key: "v", header: t("xp.w.col.version"), sticky: true, cell: (v) => <Button size="sm" onClick={() => setView(v)}>{t("xp.w.view", { v: v.version })}</Button> },
    { key: "state", header: t("xp.w.col.state"), cell: (v) => <Badge tone={v.active ? "good" : "neutral"}>{v.active ? t("xp.w.isActive") : v.activated_at ? t("xp.w.was") : t("xp.w.draft")}</Badge> },
    { key: "by", header: t("xp.w.col.by"), hideBelow: "sm", cell: (v) => <span>{v.created_by ?? "-"} <Time value={v.created_at} relativeToo /></span> },
    { key: "why", header: t("xp.w.col.why"), hideBelow: "md", cell: (v) => <span className="block max-w-sm">{v.reason}</span> },
  ];
  const p = preview?.preview;
  const noMultiplier = Number(values.sensitivity) + Number(values.volume) === 0;
  const invalid = Object.values(values).some((v) => v === "" || !Number.isInteger(Number(v)) || Number(v) < 0 || Number(v) > 1000);
  const draft = async () => {
    const weights = Object.fromEntries(factorNames.map((n) => [n, Number(values[n])]));
    setPreview(await api.post<Version>("/api/v1/exposure-weights", { reason: reason.trim(), weights }));
    reload();
  };
  const activate = async (version: number) => {
    try {
      await api.post(`/api/v1/exposure-weights/${version}/activate`);
      toast(t("xp.w.activated"));
      setPreview(null);
      reload();
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 409 && e.code === "wrong_state")) throw e;
      setPreview(null);
      reload(true);
    }
  };
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("xp.w.intro")}</p>
      {active ? <p className="text-data">{t("xp.w.active", { v: active.version })}</p> : null}
      {can("exposure.weights") ? (
        <Card>
          <CardHeader title={t("xp.w.edit")} />
          <CardBody className="grid gap-4">
            <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-4">
              {factorNames.map((n) => <Field key={n} label={t(`xp.factor.${n}`)}>{(f) => <Input {...f} disabled={busy} type="number" min={0} max={1000} value={values[n]} onChange={(e) => { setValues({ ...values, [n]: e.target.value }); setPreview(null); }} />}</Field>)}
            </div>
            <Field label={t("xp.w.reason")} hint={t("xp.reasonHint")}>{(f) => <Textarea {...f} disabled={busy} rows={2} value={reason} onChange={(e) => { setReason(e.target.value); setPreview(null); }} maxLength={2000} />}</Field>
            <InlineError error={err} />
            {noMultiplier ? <Banner tone="caution">{t("xp.w.zero")}</Banner> : null}
            <div>
              <Button variant={preview ? "secondary" : "primary"} loading={busy && !preview} disabled={busy || reason.trim().length < 10 || invalid || noMultiplier} onClick={() => void run(draft)}>{t("xp.w.preview")}</Button>
            </div>
            {preview && p ? (
              <div className="grid gap-2" role="status">
                <p className="text-body">{t("xp.w.result", { objects: p.objects, higher: p.higher, lower: p.lower, unchanged: p.unchanged })}</p>
                <PreviewRanks preview={p} />
                <div>
                  <Button variant="primary" loading={busy} onClick={() => void run(() => activate(preview.version))}>{t("xp.w.activate")}</Button>
                </div>
              </div>
            ) : null}
          </CardBody>
        </Card>
      ) : <NeedsRole permission="exposure.weights" />}
      <Card>
        <DataTable rows={versions} columns={cols} rowKey={(v) => String(v.version)} caption={t("xp.w.table")} />
      </Card>
      {view ? <VersionDetails version={view} onClose={() => setView(null)} /> : null}
    </div>
  );
}
