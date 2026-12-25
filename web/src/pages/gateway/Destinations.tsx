import { useState } from "react";
import { Plus } from "lucide-react";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, type Column } from "@/components/data";
import { Dialog } from "@/components/Dialog";
import { Banner, Denied, EmptyState, InlineError, NeedsRole } from "@/components/feedback";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, Field, Input, Select, Textarea } from "@/components/ui";
import { ApiError, api, type Schemas } from "@/lib/api";
import { useList, useWrite } from "@/lib/query";
import { t } from "@/i18n";

type Dest = Schemas["Destination"];
type Kind = Schemas["DestinationInput"]["kind"];

export function parseHosts(text: string): { hosts: { host: string; port: number }[]; bad: string[] } {
  const hosts: { host: string; port: number }[] = [];
  const bad: string[] = [];
  for (const line of text.split("\n").map((x) => x.trim()).filter(Boolean)) {
    const m = /^(.+):(\d{1,5})$/.exec(line);
    if (!m || Number(m[2]) < 1 || Number(m[2]) > 65535) bad.push(line);
    else hosts.push({ host: m[1], port: Number(m[2]) });
  }
  return { hosts, bad };
}

export function Destinations() {
  const { can } = useSession();
  const list = useList<Dest>(can("policies.read") ? "/api/v1/destinations" : null);
  const [form, setForm] = useState<{ dest?: Dest } | null>(null);
  if (!can("policies.read")) return <Denied permission="policies.read" />;
  const cols: Column<Dest>[] = [
    { key: "name", header: t("dest.col.name"), sticky: true, cell: (d) => <div className="min-w-36"><p className="font-medium">{d.name}</p><p className="text-caption text-muted-foreground">{d.provider}</p></div> },
    { key: "kind", header: t("dest.col.kind"), hideBelow: "sm", cell: (d) => t(`dest.kind.${d.kind as "model"}`) },
    { key: "trust", header: t("dest.col.trust"), cell: (d) => <Badge tone={d.trust === "approved" ? "good" : d.trust === "approved_external" ? "info" : "bad"}>{t(`dest.trust.${d.trust as "approved"}`).split(":")[0]}</Badge> },
    { key: "loc", header: t("dest.col.locality"), hideBelow: "md", cell: (d) => t(`dest.locality.${d.locality as "local"}`) },
    { key: "hosts", header: t("dest.col.hosts"), hideBelow: "md", cell: (d) => <span className="font-mono text-data break-all">{d.hosts.map((h) => `${h.host}:${h.port}`).join(", ")}</span> },
    { key: "routes", header: t("dest.col.routes"), hideBelow: "lg", cell: (d) => d.routes.join(", ") },
    { key: "act", header: <span className="sr-only">{t("action.edit")}</span>, cell: (d) => (can("settings.manage") ? <Button size="sm" onClick={() => setForm({ dest: d })} aria-label={`${t("action.edit")}: ${d.name}`}>{t("action.edit")}</Button> : null) },
  ];
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-body text-muted-foreground">{t("dest.intro")}</p>
        {can("settings.manage") ? (
          <Button variant="primary" onClick={() => setForm({})}>
            <Plus className="size-4" aria-hidden />
            {t("dest.add")}
          </Button>
        ) : (
          <NeedsRole permission="settings.manage" />
        )}
      </div>
      <Card>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(d) => d.id}
          caption={t("dest.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={<EmptyState title={t("dest.empty.title")} action={can("settings.manage") ? <Button variant="primary" onClick={() => setForm({})}>{t("dest.add")}</Button> : undefined}>{t("dest.empty.body")}</EmptyState>}
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
      {form ? <DestForm dest={form.dest} onClose={() => setForm(null)} /> : null}
    </div>
  );
}

function DestForm({ dest, onClose }: { dest?: Dest; onClose: () => void }) {
  const toast = useToast();
  const [name, setName] = useState(dest?.name ?? "");
  const [kind, setKind] = useState<Kind>((dest?.kind as Kind) ?? "model");
  const [trust, setTrust] = useState<Schemas["DestinationInput"]["trust"]>((dest?.trust as Schemas["DestinationInput"]["trust"]) ?? "unapproved");
  const [locality, setLocality] = useState<Schemas["DestinationInput"]["locality"]>((dest?.locality as "local") ?? "external");
  const [provider, setProvider] = useState(dest?.provider ?? "");
  const [account, setAccount] = useState(dest?.account ?? "");
  const [accountType, setAccountType] = useState<Schemas["DestinationInput"]["account_type"]>((dest?.account_type as "business") ?? "unknown");
  const [region, setRegion] = useState(dest?.region ?? "");
  const [hosts, setHosts] = useState((dest?.hosts ?? []).map((h) => `${h.host}:${h.port}`).join("\n"));
  const [notes, setNotes] = useState(dest?.notes ?? "");
  const [version, setVersion] = useState(dest?.version);
  const [tried, setTried] = useState(false);
  const [conflict, setConflict] = useState(false);
  const parsed = parseHosts(hosts);
  const save = useWrite<void, Dest>(
    () => {
      const body = { name: name.trim(), kind, trust, locality, provider: provider.trim(), account: account.trim(), account_type: accountType, region: region.trim(), hosts: parsed.hosts, notes: notes.trim(), version };
      return dest ? api.put<Dest>(`/api/v1/destinations/${dest.id}`, body) : api.post<Dest>("/api/v1/destinations", body);
    },
    ["/api/v1/destinations"],
    () => {
      toast(t("dest.saved"));
      onClose();
    },
  );
  const invalidMix = trust === "approved" && locality === "external";
  const submit = () => {
    setTried(true);
    setConflict(false);
    if (!name.trim() || parsed.bad.length || invalidMix) return;
    save.mutate(undefined, { onError: (e) => setConflict(e instanceof ApiError && e.code === "version_conflict") });
  };
  return (
    <Dialog open onClose={onClose} wide title={dest ? t("dest.form.edit", { name: dest.name }) : t("dest.form.new")} footer={<><Button onClick={onClose}>{t("action.cancel")}</Button><Button variant="primary" onClick={submit} loading={save.isPending}>{t("dest.form.save")}</Button></>}>
      <form className="grid gap-4" onSubmit={(e) => e.preventDefault()}>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("dest.form.name")} error={tried && !name.trim() ? t("field.required") : undefined}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}</Field>
          <Field label={t("dest.form.kind")}>
            {(p) => (
              <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
                {(["model", "tool", "partner", "person", "storage", "device", "application"] as const).map((k) => <option key={k} value={k}>{t(`dest.kind.${k}`)}</option>)}
              </Select>
            )}
          </Field>
          <Field label={t("dest.form.locality")}>
            {(p) => (
              <Select {...p} value={locality} onChange={(e) => setLocality(e.target.value as typeof locality)}>
                <option value="local">{t("dest.locality.local")}</option>
                <option value="external">{t("dest.locality.external")}</option>
              </Select>
            )}
          </Field>
          <Field label={t("dest.form.trust")} error={tried && invalidMix ? t("dest.form.externalApproved") : undefined}>
            {(p) => (
              <Select {...p} value={trust} onChange={(e) => setTrust(e.target.value as typeof trust)}>
                {(["approved", "approved_external", "unapproved"] as const).map((k) => <option key={k} value={k}>{t(`dest.trust.${k}`)}</option>)}
              </Select>
            )}
          </Field>
          <Field label={t("dest.form.provider")} optional>{(p) => <Input {...p} value={provider} onChange={(e) => setProvider(e.target.value)} maxLength={100} />}</Field>
          <Field label={t("dest.form.region")} optional>{(p) => <Input {...p} value={region} onChange={(e) => setRegion(e.target.value)} maxLength={60} />}</Field>
          <Field label={t("dest.form.account")} optional>{(p) => <Input {...p} value={account} onChange={(e) => setAccount(e.target.value)} maxLength={200} />}</Field>
          <Field label={t("dest.form.accountType")}>
            {(p) => (
              <Select {...p} value={accountType} onChange={(e) => setAccountType(e.target.value as typeof accountType)}>
                {(["business", "personal", "unknown"] as const).map((k) => <option key={k} value={k}>{t(`dest.accountType.${k}`)}</option>)}
              </Select>
            )}
          </Field>
        </div>
        <Field label={t("dest.form.hosts")} hint={t("dest.form.hostsHint")} error={tried && parsed.bad.length ? `${t("dest.form.hostInvalid")} ${parsed.bad.join(", ")}` : undefined}>
          {(p) => <Textarea {...p} className="font-mono" rows={3} value={hosts} onChange={(e) => setHosts(e.target.value)} spellCheck={false} />}
        </Field>
        <Field label={t("dest.form.notes")} optional>{(p) => <Textarea {...p} rows={2} value={notes} onChange={(e) => setNotes(e.target.value)} maxLength={1000} />}</Field>
        {conflict ? (
          <Banner
            tone="caution"
            title={t("state.conflict")}
            actions={
              <Button
                onClick={async () => {
                  const fresh = await api.get<{ items: Dest[] }>("/api/v1/destinations", { limit: 500 });
                  setVersion(fresh.items.find((d) => d.id === dest?.id)?.version);
                  setConflict(false);
                }}
              >
                {t("state.conflictLoad")}
              </Button>
            }
          >
            <p>{t("dest.conflict")}</p>
          </Banner>
        ) : (
          <InlineError error={save.error} />
        )}
      </form>
    </Dialog>
  );
}
