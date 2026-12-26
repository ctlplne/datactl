import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Plus } from "lucide-react";
import { useSession } from "@/auth/session";
import { ConfirmDialog } from "@/components/Dialog";
import { Banner, EmptyState, ErrorState, InlineError, NeedsRole, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input, Select, Textarea } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { formatNumber, formatTime, localMinute, relative } from "@/lib/format";
import { duration, streamState } from "@/lib/siem";
import { useGet } from "@/lib/query";
import { t } from "@/i18n";

type Stream = Schemas["ExportStream"];
const classes = ["audit", "decision", "case", "change", "finding"] as const;
const formats = ["https", "splunk_hec", "sentinel", "syslog"] as const;

function streamChanged(error: unknown) {
  return error instanceof ApiError && error.status === 409 && error.code === "stream_changed";
}

export function SiemExport() {
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const q = useGet<Page<Stream>>("/api/v1/export-streams", undefined, { refetchInterval: 5000 });
  const [form, setForm] = useState<{ stream?: Stream } | null>(null);
  const [replay, setReplay] = useState<Stream | null>(null);
  const [del, setDel] = useState<Stream | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const manage = can("export.manage");
  const refresh = () => qc.invalidateQueries({ queryKey: ["/api/v1/export-streams"] });
  const reload = async (id: string) => {
    const latest = await q.refetch();
    const stream = latest.data?.items.find((s) => s.id === id);
    setForm((current) => current?.stream?.id !== id ? current : !latest.error && stream?.updated_at ? { stream } : null);
  };
  const run = async (fn: () => Promise<unknown>) => {
    setErr(null);
    try {
      await fn();
      toast(t("sx.saved"));
    } catch (e) {
      setErr(e);
    }
    await refresh();
  };
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const items = q.data?.items ?? [];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("sx.intro")}</p>
      <Banner tone="info">
        <p>{t("sx.never")}</p>
        <p>{t("sx.retention")}</p>
        <p>{t("sx.untested")}</p>
      </Banner>
      {manage ? <div><Button variant="primary" onClick={() => setForm({})}><Plus className="size-4" aria-hidden />{t("sx.add")}</Button></div> : <NeedsRole permission="export.manage" />}
      {streamChanged(err) ? <Banner tone="caution" title={t("sx.changed")}>{t("sx.changedState")}</Banner> : <InlineError error={err} />}
      {!items.length ? <Card><EmptyState title={t("sx.empty")}>{t("sx.emptyBody")}</EmptyState></Card> : null}
      {items.map((s) => {
        const state = streamState(s);
        return (
          <Card key={s.id}>
            <CardHeader title={s.name} description={`${t(`sx.format.${s.format as "https"}`)} · ${s.address}`} actions={<Badge tone={state === "ok" ? "good" : state === "failing" ? "bad" : state === "paused" ? "caution" : "neutral"}>{t(`sx.state.${state}`)}</Badge>} />
            <CardBody className="grid gap-2 text-data">
              <p>{s.waiting ? t("sx.lag", { n: formatNumber(s.waiting), age: duration(s.lag_seconds) }) : t("sx.lagNone")} · {t("sx.delivered", { n: formatNumber(s.delivered) })}{s.last_success_at ? ` · ${t("sx.lastOk", { when: relative(s.last_success_at) })}` : ""}</p>
              {s.last_error ? <p className="text-destructive">{t("sx.error", { code: s.last_error, n: s.failed_attempts, when: s.next_attempt_at ? formatTime(s.next_attempt_at) : "-" })}</p> : null}
              {s.dropped ? <p className="text-destructive">{t("sx.lost", { n: formatNumber(s.dropped), when: formatTime(s.dropped_at) })}</p> : null}
              <p className="text-muted-foreground">{t("sx.sends", { what: (s.classes ?? []).join(", ") })}{s.ocsf ? " · OCSF" : ""}{s.include_names ? ` · ${t("sx.names")}` : ""}{s.include_people ? ` · ${t("sx.people")}` : ""}</p>
              {manage && !s.updated_at ? <Banner tone="caution">{t("sx.noRevision")}</Banner> : null}
              {manage ? (
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" disabled={!s.updated_at} aria-label={`${t("sx.edit")}: ${s.name}`} onClick={() => { setErr(null); setForm({ stream: s }); }}>{t("sx.edit")}</Button>
                  <Button size="sm" disabled={!s.updated_at} aria-label={`${s.paused ? t("sx.resume") : t("sx.pause")}: ${s.name}`} onClick={() => void run(() => api.put(`/api/v1/export-streams/${s.id}`, inputOf(s, { paused: !s.paused })))}>{s.paused ? t("sx.resume") : t("sx.pause")}</Button>
                  <Button size="sm" aria-label={`${t("sx.replay")}: ${s.name}`} onClick={() => setReplay(s)}>{t("sx.replay")}</Button>
                  <Button size="sm" variant="destructive-outline" aria-label={`${t("sx.delete")}: ${s.name}`} onClick={() => setDel(s)}>{t("sx.delete")}</Button>
                </div>
              ) : null}
            </CardBody>
          </Card>
        );
      })}
      {form ? <StreamForm key={form.stream?.updated_at} stream={form.stream} onReload={reload} onClose={() => setForm(null)} onDone={async () => { setForm(null); toast(t("sx.saved")); await refresh(); }} /> : null}
      {replay ? <Replay stream={replay} onClose={() => setReplay(null)} onDone={async () => { setReplay(null); toast(t("sx.saved")); await refresh(); }} /> : null}
      {del ? <ConfirmDialog open title={t("sx.delete.title", { name: del.name })} body={t("sx.delete.body")} confirmLabel={t("sx.delete")} destructive onClose={() => setDel(null)} onConfirm={() => { const id = del.id; setDel(null); void run(() => api.del(`/api/v1/export-streams/${id}`)); }} /> : null}
    </div>
  );
}

/** What the server wants for an existing stream; the token stays as stored unless a new one is given. */
function inputOf(s: Stream, over: Pick<Schemas["ExportStreamInput"], "paused">) {
  return { name: s.name, format: s.format as Schemas["ExportStreamInput"]["format"], address: s.address, classes: s.classes ?? [], ocsf: s.ocsf, include_names: s.include_names, include_people: s.include_people, ca_pem: s.ca_pem, settings: s.settings, if_updated_at: s.updated_at, ...over };
}

function Replay({ stream, onClose, onDone }: { stream: Stream; onClose: () => void; onDone: () => Promise<void> }) {
  const [from, setFrom] = useState(() => localMinute(new Date(Date.now() - 86_400_000)));
  return (
    <FormDialog title={t("sx.replay.title", { name: stream.name })} submitLabel={t("sx.replay")} onClose={onClose} disabled={!from} onSubmit={async () => {
      await api.post(`/api/v1/export-streams/${stream.id}/replay`, { from: new Date(from).toISOString() });
      await onDone();
    }}>
      <p className="text-body">{t("sx.replay.body")}</p>
      <Field label={t("sx.replay.from")} className="max-w-xs">{(p) => <Input {...p} type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} />}</Field>
    </FormDialog>
  );
}

function StreamForm({ stream, onClose, onDone, onReload }: { stream?: Stream; onClose: () => void; onDone: () => Promise<void>; onReload: (id: string) => Promise<void> }) {
  const [name, setName] = useState(stream?.name ?? "");
  const [format, setFormat] = useState<Schemas["ExportStreamInput"]["format"]>((stream?.format as "https") ?? "https");
  const [address, setAddress] = useState(stream?.address ?? "");
  const [token, setToken] = useState("");
  const [picked, setPicked] = useState<string[]>(stream?.classes ?? ["audit", "decision", "case", "change", "finding"]);
  const [ocsf, setOcsf] = useState(stream?.ocsf ?? false);
  const [names, setNames] = useState(stream?.include_names ?? false);
  const [people, setPeople] = useState(stream?.include_people ?? false);
  const [ca, setCa] = useState(stream?.ca_pem ?? "");
  const [removeCredential, setRemoveCredential] = useState(false);
  const [settings, setSettings] = useState<Record<string, string>>((stream?.settings as Record<string, string>) ?? {});
  const fields = format === "sentinel" ? (["entra_tenant_id", "client_id", "rule_id", "stream_name", "token_url"] as const) : format === "splunk_hec" ? (["index", "sourcetype"] as const) : ([] as const);
  const labels = { entra_tenant_id: "sx.entra", client_id: "sx.client", rule_id: "sx.rule", stream_name: "sx.stream", token_url: "sx.tokenUrl", index: "sx.index", sourcetype: "sx.sourcetype" } as const;
  const tokenWanted = format !== "syslog";
  const missingSetting = format === "sentinel" && fields.some((f) => f !== "token_url" && !settings[f]?.trim());
  // Credentials are bound to the exact receiver settings and trust roots.
  // Keep their original bytes on unrelated edits, including PEM line endings.
  const settingsOut = Object.fromEntries(fields.filter((f) => settings[f]?.trim()).map((f) => [f, settings[f]]));
  const changed = stream && (stream.format !== format || stream.address !== address.trim() || (stream.ca_pem ?? "") !== ca ||
    Object.keys(stream.settings ?? {}).length !== Object.keys(settingsOut).length ||
    Object.entries(stream.settings ?? {}).some(([key, value]) => settingsOut[key] !== value));
  const losesCredential = stream?.has_token && changed && !(tokenWanted && token.trim());
  return (
    <FormDialog wide title={stream ? `${t("sx.edit")}: ${stream.name}` : t("sx.add")} submitLabel={t("action.save")} onClose={onClose}
      explain={(error) => stream && streamChanged(error) ? (
        <Banner tone="caution" title={t("sx.changed")} actions={<Button onClick={() => void onReload(stream.id)}>{t("action.discardReload")}</Button>}>
          {t("sx.changedEdit")}
        </Banner>
      ) : null}
      disabled={!name.trim() || !address.trim() || !picked.length || missingSetting || (losesCredential && !removeCredential) || (!!stream && !stream.updated_at)} onSubmit={async () => {
      const reference = /^(env|file):/.test(token.trim());
      const body = {
        name: name.trim(), format, address: address.trim(), classes: picked, ocsf, include_names: names, include_people: people, paused: stream?.paused ?? false,
        ...(ca ? { ca_pem: ca } : {}),
        ...(fields.length ? { settings: settingsOut } : {}),
        ...(tokenWanted && token.trim() ? (reference ? { token_ref: token.trim() } : { token: token.trim() }) : {}),
      };
      // Only the snapshot the operator edited can authorize this replacement.
      // Parsing as Date would drop the sub-millisecond part of the revision.
      if (stream) await api.put(`/api/v1/export-streams/${stream.id}`, { ...body, if_updated_at: stream.updated_at });
      else await api.post("/api/v1/export-streams", body);
      await onDone();
    }}>
      <Field label={t("sx.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}</Field>
      <Field label={t("sx.format")}>{(p) => <Select {...p} value={format} onChange={(e) => setFormat(e.target.value as typeof format)}>{formats.map((f) => <option key={f} value={f}>{t(`sx.format.${f}`)}</option>)}</Select>}</Field>
      <Field label={t("sx.address")} hint={t(format === "syslog" ? "sx.addressHint.syslog" : "sx.addressHint.url")}>{(p) => <Input {...p} value={address} onChange={(e) => setAddress(e.target.value)} maxLength={500} />}</Field>
      {tokenWanted ? <Field label={t("sx.token")} hint={t(stream?.has_token ? "sx.tokenKeep" : "sx.tokenHint")}>{(p) => <Input {...p} type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} maxLength={4000} />}</Field> : null}
      {fields.map((f) => <Field key={f} label={t(labels[f])} optional={format !== "sentinel" || f === "token_url"} hint={f === "token_url" ? t("sx.tokenUrlHint") : undefined}>{(p) => <Input {...p} type={f === "token_url" ? "url" : "text"} value={settings[f] ?? ""} onChange={(e) => setSettings({ ...settings, [f]: e.target.value })} maxLength={f === "token_url" ? 500 : f === "stream_name" ? 200 : 100} />}</Field>)}
      <fieldset className="grid gap-1.5"><legend className="text-data font-medium">{t("sx.classes")}</legend>{classes.map((c) => <Checkbox key={c} label={t(`sx.class.${c}`)} checked={picked.includes(c)} onChange={(e) => setPicked(e.target.checked ? [...picked, c] : picked.filter((x) => x !== c))} />)}</fieldset>
      <Checkbox label={t("sx.ocsf")} checked={ocsf} onChange={(e) => setOcsf(e.target.checked)} />
      <fieldset className="grid gap-1.5"><legend className="sr-only">{t("sx.names")}</legend><Checkbox label={t("sx.names")} checked={names} onChange={(e) => setNames(e.target.checked)} /><Checkbox label={t("sx.people")} checked={people} onChange={(e) => setPeople(e.target.checked)} /><p className="text-caption text-muted-foreground">{t("sx.namesHint")}</p></fieldset>
      <Field label={t("sx.ca")} hint={t("sx.caHint")} optional>{(p) => <Textarea {...p} rows={2} className="font-mono" value={ca} onChange={(e) => setCa(e.target.value)} spellCheck={false} maxLength={20000} />}</Field>
      {losesCredential ? <Banner tone="caution">
        <p>{t("sx.tokenDrop")}</p>
        <Checkbox label={t("sx.tokenRemove")} checked={removeCredential} onChange={(e) => setRemoveCredential(e.target.checked)} />
      </Banner> : null}
    </FormDialog>
  );
}
