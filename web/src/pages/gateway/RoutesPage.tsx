import { useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { Link } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, type Column } from "@/components/data";
import { Dialog } from "@/components/Dialog";
import { Banner, Denied, EmptyState, InlineError, NeedsRole } from "@/components/feedback";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, Checkbox, Field, Input, Select, Textarea } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { useGet, useList, useWrite } from "@/lib/query";
import { t } from "@/i18n";
import { channelDraft, channelSettings, type ChannelDraft } from "@/lib/channelRoute";
import { ChannelSettingsFields } from "./ChannelSettingsFields";

type Route = Schemas["GatewayRoute"];
type Binding = Schemas["PolicyBinding"];
const protocols: Record<string, string[]> = { model: ["openai", "anthropic", "ollama"], mcp: ["mcp"], file: ["http"], app: ["decision"], icap: ["icap"], mail: ["smtp"] };
const kinds = ["model", "mcp", "file", "app", "icap", "mail"] as const;

const pairs = (s: string, sep: string) => Object.fromEntries(s.split("\n").map((x) => x.trim()).filter(Boolean).map((l) => { const i = l.indexOf(sep); return i < 0 ? [l, ""] : [l.slice(0, i).trim(), l.slice(i + 1).trim()]; }));
const unpairs = (o: Record<string, string> | undefined, sep: string) => Object.entries(o ?? {}).map(([k, v]) => `${k} ${sep} ${v}`).join("\n");

export function RoutesPage() {
  const { can } = useSession();
  const list = useList<Route>(can("policies.read") ? "/api/v1/gateway-routes" : null);
  const dests = useGet<Page<Schemas["Destination"]>>(can("policies.read") ? "/api/v1/destinations" : null);
  const [form, setForm] = useState<{ route?: Route } | null>(null);
  if (!can("policies.read")) return <Denied permission="policies.read" />;
  const noDest = dests.data && dests.data.items.length === 0;
  const cols: Column<Route>[] = [
    { key: "name", header: t("routes.col.name"), sticky: true, cell: (r) => <span className="font-medium">{r.name}</span> },
    { key: "kind", header: t("routes.col.kind"), hideBelow: "sm", cell: (r) => <>{t(`routes.form.kind.${r.kind as "model"}`)} <span className="text-caption text-muted-foreground">({r.protocol})</span></> },
    { key: "up", header: t("routes.col.upstream"), cell: (r) => <span className="font-mono text-data break-all">{r.upstream}</span> },
    { key: "dest", header: t("routes.col.destination"), hideBelow: "md", cell: (r) => r.destination_name },
    { key: "state", header: t("routes.col.state"), cell: (r) => <Badge tone={r.enabled ? "good" : "neutral"}>{r.enabled ? t("routes.enabled") : t("routes.disabled")}</Badge> },
    { key: "act", header: <span className="sr-only">{t("action.edit")}</span>, cell: (r) => (can("settings.manage") ? <Button size="sm" onClick={() => setForm({ route: r })} aria-label={`${t("action.edit")}: ${r.name}`}>{t("action.edit")}</Button> : null) },
  ];
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-body text-muted-foreground">{t("routes.intro")}</p>
        {can("settings.manage") ? (
          <Button variant="primary" onClick={() => setForm({})} disabled={!!noDest}>
            <Plus className="size-4" aria-hidden />
            {t("routes.add")}
          </Button>
        ) : (
          <NeedsRole permission="settings.manage" />
        )}
      </div>
      {noDest ? <Banner tone="info">{t("routes.needDestination")} <Link to="/gateway/destinations" className="font-medium text-primary underline">{t("gateway.tab.destinations")}</Link></Banner> : null}
      <Card>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(r) => r.id}
          caption={t("routes.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={<EmptyState title={t("routes.empty.title")}>{t("routes.empty.body")}</EmptyState>}
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
      {form ? <RouteForm route={form.route} destinations={dests.data?.items ?? []} onClose={() => setForm(null)} /> : null}
    </div>
  );
}

interface BindingDraft {
  tool: string;
  argument: string;
  resource_type: string;
  write: boolean;
  fields: string;
}

function RouteForm({ route, destinations, onClose }: { route?: Route; destinations: Schemas["Destination"][]; onClose: () => void }) {
  const toast = useToast();
  const s = route?.settings;
  const [name, setName] = useState(route?.name ?? "");
  const [kind, setKind] = useState<Schemas["RouteInput"]["kind"]>((route?.kind as "model") ?? "model");
  const [protocol, setProtocol] = useState<Schemas["RouteInput"]["protocol"]>((route?.protocol as "openai") ?? "openai");
  const [upstream, setUpstream] = useState(route?.upstream ?? "");
  const [chosenDestination, setDestination] = useState(route?.destination_id ?? "");
  // The select shows the first destination until the person picks another, so that is the value that is sent.
  const destination = chosenDestination || destinations[0]?.id || "";
  const [credential, setCredential] = useState(route?.credential ?? "");
  const [enabled, setEnabled] = useState(route?.enabled ?? true);
  const [header, setHeader] = useState(s?.credential_header ?? "");
  const [maxReq, setMaxReq] = useState(s?.max_request_bytes ? String(s.max_request_bytes) : "");
  const [maxRes, setMaxRes] = useState(s?.max_response_bytes ? String(s.max_response_bytes) : "");
  const [stream, setStream] = useState<string>(s?.stream ?? "");
  const [models, setModels] = useState((s?.models ?? []).join("\n"));
  const [tools, setTools] = useState(unpairs(s?.tools, "="));
  const [bindings, setBindings] = useState<BindingDraft[]>((s?.bindings ?? []).map((b) => ({ tool: b.tool, argument: b.argument, resource_type: b.resource_type, write: !!b.write, fields: unpairs(b.fields, "=") })));
  const [channel, setChannel] = useState<ChannelDraft>(() => channelDraft(s?.channel));
  const [version, setVersion] = useState(route?.version);
  const [tried, setTried] = useState(false);
  const [conflict, setConflict] = useState(false);
  const save = useWrite<void, Route>(
    () => {
      const settings: Schemas["RouteSettings"] = {
        credential_header: header.trim() || undefined,
        max_request_bytes: maxReq ? Number(maxReq) : undefined,
        max_response_bytes: maxRes ? Number(maxRes) : undefined,
        stream: (stream || undefined) as "window" | "hold" | undefined,
        models: models.split("\n").map((x) => x.trim()).filter(Boolean),
        tools: tools.trim() ? pairs(tools, "=") : undefined,
        channel: channelSettings(kind, channel),
        bindings: bindings.map<Binding>((b) => ({ tool: b.tool.trim(), argument: b.argument.trim(), resource_type: b.resource_type.trim(), write: b.write || undefined, fields: b.fields.trim() ? pairs(b.fields, "=") : undefined })),
      };
      const body = { name: name.trim(), kind, protocol, upstream: upstream.trim(), destination_id: destination, credential: credential.trim(), enabled, settings, version };
      return route ? api.put<Route>(`/api/v1/gateway-routes/${route.id}`, body) : api.post<Route>("/api/v1/gateway-routes", body);
    },
    ["/api/v1/gateway-routes"],
    () => {
      toast(t("routes.saved"));
      onClose();
    },
  );
  const nameOk = /^[a-z0-9][a-z0-9-]{0,62}$/.test(name.trim());
  const setKindAndProtocol = (k: typeof kind) => {
    setKind(k);
    setProtocol(protocols[k][0] as typeof protocol);
  };
  const submit = () => {
    setTried(true);
    setConflict(false);
    if (!nameOk || !upstream.trim() || !destination) return;
    save.mutate(undefined, { onError: (e) => setConflict(e instanceof ApiError && e.code === "version_conflict") });
  };
  const setB = (i: number, patch: Partial<BindingDraft>) => setBindings(bindings.map((b, j) => (j === i ? { ...b, ...patch } : b)));
  return (
    <Dialog open onClose={onClose} wide title={route ? t("routes.form.edit", { name: route.name }) : t("routes.form.new")} footer={<><Button onClick={onClose}>{t("action.cancel")}</Button><Button variant="primary" onClick={submit} loading={save.isPending}>{t("routes.form.save")}</Button></>}>
      <form className="grid gap-4" onSubmit={(e) => e.preventDefault()}>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("routes.form.name")} hint={t("routes.form.nameHint")} error={tried && !nameOk ? t("deploy.groupInvalid") : undefined}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
          <Field label={t("routes.form.destination")}>
            {(p) => (
              <Select {...p} value={destination} onChange={(e) => setDestination(e.target.value)}>
                {destinations.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
              </Select>
            )}
          </Field>
          <Field label={t("routes.form.kind")}>
            {(p) => (
              <Select {...p} value={kind} onChange={(e) => setKindAndProtocol(e.target.value as typeof kind)}>
                {kinds.map((k) => <option key={k} value={k}>{t(`routes.form.kind.${k}`)}</option>)}
              </Select>
            )}
          </Field>
          <Field label={t("routes.form.protocol")}>
            {(p) => (
              <Select {...p} value={protocol} onChange={(e) => setProtocol(e.target.value as typeof protocol)}>
                {protocols[kind].map((k) => <option key={k}>{k}</option>)}
              </Select>
            )}
          </Field>
        </div>
        <Field label={t("routes.form.upstream")} hint={t(kind === "app" || kind === "icap" || kind === "mail" ? `routes.form.upstreamHint.${kind}` : "routes.form.upstreamHint")} error={tried && !upstream.trim() ? t("field.required") : undefined}>
          {(p) => <Input {...p} className="ui-input font-mono" value={upstream} onChange={(e) => setUpstream(e.target.value)} placeholder={kind === "mail" ? "smtp://next-hop.example.com:25" : "https://api.example.com/v1"} />}
        </Field>
        <Field label={t("routes.form.credential")} hint={t("routes.form.credentialHint")} optional>
          {(p) => <Input {...p} className="ui-input font-mono" value={credential} onChange={(e) => setCredential(e.target.value)} placeholder="env:UPSTREAM_API_KEY" autoComplete="off" />}
        </Field>
        {kind === "app" || kind === "icap" || kind === "mail" ? <ChannelSettingsFields kind={kind} draft={channel} set={(p) => setChannel({ ...channel, ...p })} destinations={destinations} /> : null}
        <Checkbox label={t("routes.form.enabled")} checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        <details className="rounded-panel border border-border p-4">
          <summary className="cursor-pointer text-body font-semibold">{t("routes.form.advanced")}</summary>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <Field label={t("routes.form.credentialHeader")} hint={t("routes.form.credentialHeaderHint")} optional>{(p) => <Input {...p} value={header} onChange={(e) => setHeader(e.target.value)} />}</Field>
            <Field label={t("routes.form.stream")}>
              {(p) => (
                <Select {...p} value={stream} onChange={(e) => setStream(e.target.value)}>
                  <option value="">{t("routes.form.stream.default")}</option>
                  <option value="window">{t("routes.form.stream.window")}</option>
                  <option value="hold">{t("routes.form.stream.hold")}</option>
                </Select>
              )}
            </Field>
            <Field label={t("routes.form.maxRequest")} optional>{(p) => <Input {...p} type="number" min={0} max={268435456} value={maxReq} onChange={(e) => setMaxReq(e.target.value)} />}</Field>
            <Field label={t("routes.form.maxResponse")} optional>{(p) => <Input {...p} type="number" min={0} max={268435456} value={maxRes} onChange={(e) => setMaxRes(e.target.value)} />}</Field>
            <Field label={t("routes.form.models")} hint={t("routes.form.modelsHint")} className="sm:col-span-2" optional>{(p) => <Textarea {...p} className="font-mono" rows={2} value={models} onChange={(e) => setModels(e.target.value)} spellCheck={false} />}</Field>
            <Field label={t("routes.form.tools")} hint={t("routes.form.toolsHint")} className="sm:col-span-2" optional>{(p) => <Textarea {...p} className="font-mono" rows={2} value={tools} onChange={(e) => setTools(e.target.value)} spellCheck={false} />}</Field>
          </div>
        </details>
        {kind === "mcp" ? (
          <fieldset className="grid gap-3">
            <legend className="text-data font-semibold">{t("routes.form.bindings")}</legend>
            <p className="text-data text-muted-foreground">{t("routes.form.bindingsHelp")}</p>
            {bindings.length === 0 ? <p className="text-data text-muted-foreground">{t("routes.form.bindingsNone")}</p> : null}
            {bindings.map((b, i) => (
              <div key={i} className="grid gap-3 rounded-panel border border-border p-3">
                <div className="grid gap-3 sm:grid-cols-3">
                  <Field label={t("routes.form.bindingTool")}>{(p) => <Input {...p} className="ui-input font-mono" value={b.tool} onChange={(e) => setB(i, { tool: e.target.value })} />}</Field>
                  <Field label={t("routes.form.bindingArgument")}>{(p) => <Input {...p} className="ui-input font-mono" value={b.argument} onChange={(e) => setB(i, { argument: e.target.value })} />}</Field>
                  <Field label={t("routes.form.bindingType")}>{(p) => <Input {...p} value={b.resource_type} onChange={(e) => setB(i, { resource_type: e.target.value })} />}</Field>
                </div>
                <Checkbox label={t("routes.form.bindingWrite")} checked={b.write} onChange={(e) => setB(i, { write: e.target.checked })} />
                <Field label={t("routes.form.bindingFields")} hint={t("routes.form.bindingFieldsHint")} optional>{(p) => <Textarea {...p} className="font-mono" rows={3} value={b.fields} onChange={(e) => setB(i, { fields: e.target.value })} spellCheck={false} />}</Field>
                <div>
                  <Button size="sm" variant="ghost" onClick={() => setBindings(bindings.filter((_, j) => j !== i))}>
                    <Trash2 className="size-4" aria-hidden />
                    {t("routes.form.bindingRemove")}
                  </Button>
                </div>
              </div>
            ))}
            <div>
              <Button size="sm" onClick={() => setBindings([...bindings, { tool: "", argument: "", resource_type: "", write: false, fields: "" }])}>
                <Plus className="size-4" aria-hidden />
                {t("routes.form.bindingsAdd")}
              </Button>
            </div>
          </fieldset>
        ) : null}
        {conflict ? (
          <Banner
            tone="caution"
            title={t("state.conflict")}
            actions={
              <Button
                onClick={async () => {
                  const fresh = await api.get<{ items: Route[] }>("/api/v1/gateway-routes", { limit: 500 });
                  setVersion(fresh.items.find((r) => r.id === route?.id)?.version);
                  setConflict(false);
                }}
              >
                {t("state.conflictLoad")}
              </Button>
            }
          >
            <p>{t("routes.conflict")}</p>
          </Banner>
        ) : (
          <InlineError error={save.error} />
        )}
      </form>
    </Dialog>
  );
}
