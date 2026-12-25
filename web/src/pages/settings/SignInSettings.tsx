import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { DataTable, Time, type Column } from "@/components/data";
import { ConfirmDialog, Dialog } from "@/components/Dialog";
import { Banner, EmptyState, InlineError } from "@/components/feedback";
import { OneTimeSecret } from "@/components/OneTimeSecret";
import { PageHeader } from "@/components/page";
import { Badge, Button, Card, CardBody, CardHeader, Field, Input, Select, Textarea } from "@/components/ui";
import { api, request, type Page } from "@/lib/api";
import { useGet, useWrite } from "@/lib/query";
import { t, type MessageKey } from "@/i18n";

interface Provider {
  id: string;
  kind: "oidc" | "saml";
  name: string;
  status: "draft" | "active" | "disabled";
  tested: boolean;
  people: number;
  redirect_url: string;
  sp_metadata_url?: string;
  certificates?: { fingerprint: string; subject: string; not_after: string }[];
  domains: { domain: string; verified: boolean }[];
}

interface TestResult {
  subject: string;
  email?: string;
  groups: string[];
  claims: Record<string, string[]>;
  second_factor: boolean;
  resolves: string;
  problems: string[];
}

interface Credential {
  id: string;
  name: string;
  expires_at: string;
  last_used_at?: string;
  revoked_at?: string;
}

interface Preview {
  people_checked: number;
  people_changed: number;
  roles_gained: number;
  roles_lost: number;
  would_lock_out: boolean;
}

const PROVIDERS = "/api/v1/identity-providers";

export function SignInSettings() {
  const [params] = useSearchParams();
  const test = params.get("test");
  const list = useGet<Page<Provider>>(PROVIDERS);
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [disabling, setDisabling] = useState<Provider | null>(null);
  const qc = useQueryClient();
  const refresh = () => void qc.invalidateQueries({ queryKey: [PROVIDERS] });

  const startTest = useWrite(
    (p: Provider) => request<{ redirect_url: string }>("POST", `${PROVIDERS}/${p.id}/test`, { body: {}, idempotent: false }),
    [],
    (r) => window.location.assign(r.redirect_url),
  );
  const [rotating, setRotating] = useState<Provider | null>(null);
  const [newSecret, setNewSecret] = useState("");
  const rotate = useWrite((x: { p: Provider; what: string; secret?: string }) => api.post<Provider>(`${PROVIDERS}/${x.p.id}/rotate`, { what: x.what, client_secret: x.secret }), [PROVIDERS], () => setRotating(null));
  const activate = useWrite((p: Provider) => api.post<Provider>(`${PROVIDERS}/${p.id}/activate`, {}), [PROVIDERS]);
  const disable = useWrite((p: Provider) => api.post<Provider>(`${PROVIDERS}/${p.id}/disable`, {}), [PROVIDERS], () => setDisabling(null));
  const run = (fn: () => Promise<unknown>) => {
    setError(null);
    fn().catch(setError);
  };

  const columns: Column<Provider>[] = [
    { key: "name", header: t("sso.col.name"), sticky: true, cell: (p) => p.name },
    { key: "kind", header: t("sso.col.kind"), cell: (p) => t(p.kind === "oidc" ? "sso.kind.oidc" : "sso.kind.saml"), hideBelow: "sm" },
    {
      key: "status",
      header: t("sso.col.status"),
      cell: (p) => (
        <span className="flex gap-2">
          <Badge tone={p.status === "active" ? "good" : p.status === "disabled" ? "bad" : "neutral"}>{t(`sso.status.${p.status}` as MessageKey)}</Badge>
          <Badge tone={p.tested ? "good" : "caution"}>{p.tested ? t("sso.tested") : t("sso.notTested")}</Badge>
        </span>
      ),
    },
    { key: "domains", header: t("sso.col.domains"), cell: (p) => p.domains.map((d) => d.domain).join(", "), hideBelow: "md" },
    { key: "people", header: t("sso.col.people"), cell: (p) => p.people, align: "right", hideBelow: "md" },
    {
      key: "actions",
      header: t("sso.col.actions"),
      cell: (p) => (
        <span className="flex flex-wrap gap-2">
          <Button size="sm" onClick={() => run(() => startTest.mutateAsync(p))}>
            {t("sso.test")}
          </Button>
          <Button size="sm" onClick={() => (p.kind === "saml" ? run(() => rotate.mutateAsync({ p, what: "metadata" })) : setRotating(p))}>
            {p.kind === "saml" ? t("sso.rotate.metadata") : t("sso.rotate.secret")}
          </Button>
          {p.status !== "active" ? (
            <Button size="sm" variant="primary" disabled={!p.tested} onClick={() => run(() => activate.mutateAsync(p))}>
              {t("sso.activate")}
            </Button>
          ) : (
            <Button size="sm" variant="destructive-outline" onClick={() => setDisabling(p)}>
              {t("sso.disable")}
            </Button>
          )}
        </span>
      ),
    },
  ];

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-6">
      <PageHeader title={t("sso.title")} intro={t("sso.intro")} />
      {test ? <TestPanel id={test} /> : null}
      <Card>
        <CardHeader title={t("sso.providers")} actions={<Button variant="primary" onClick={() => setAdding(true)}>{t("sso.add")}</Button>} />
        <CardBody>
          {error ? <InlineError error={error} /> : null}
          <DataTable
            rows={list.data?.items ?? []}
            columns={columns}
            rowKey={(p) => p.id}
            caption={t("sso.providers")}
            loading={list.isLoading}
            error={list.error}
            onRetry={() => void list.refetch()}
            empty={<EmptyState title={t("sso.none")}>{t("sso.noneHint")}</EmptyState>}
          />
          {(list.data?.items ?? []).map((p) => (
            <div key={p.id} className="mt-2 text-caption wrap-anywhere text-muted-foreground">
              <p>
                {p.name}: {t("sso.redirect", { url: p.redirect_url })}
              </p>
              {p.sp_metadata_url ? (
                <p>
                  {t("sso.metadataAt")} <a className="underline" href={p.sp_metadata_url}>{p.sp_metadata_url}</a>
                </p>
              ) : null}
              {(p.certificates ?? []).map((c) => (
                <p key={c.fingerprint} className="font-mono">
                  {t("sso.cert", { fingerprint: c.fingerprint.slice(0, 16), subject: c.subject })} <Time value={c.not_after} />
                </p>
              ))}
            </div>
          ))}
        </CardBody>
      </Card>
      <Accounts providers={list.data?.items ?? []} />
      <Mappings providers={list.data?.items ?? []} />
      <Credentials />
      <AddProvider open={adding} onClose={() => setAdding(false)} onDone={() => { setAdding(false); refresh(); }} />
      <Dialog
        open={!!rotating}
        onClose={() => setRotating(null)}
        title={t("sso.rotate.secretTitle", { name: rotating?.name ?? "" })}
        footer={
          <Button variant="primary" disabled={!newSecret} loading={rotate.isPending} onClick={() => run(() => rotate.mutateAsync({ p: rotating as Provider, what: "client_secret", secret: newSecret }).then(() => setNewSecret("")))}>
            {t("sso.rotate.save")}
          </Button>
        }
      >
        <Field label={t("sso.form.clientSecret")}>{(f) => <Input {...f} type="password" autoComplete="off" value={newSecret} onChange={(e) => setNewSecret(e.target.value)} />}</Field>
      </Dialog>
      <ConfirmDialog
        open={!!disabling}
        title={t("sso.disableTitle", { name: disabling?.name ?? "" })}
        body={t("sso.disableBody")}
        confirmLabel={t("sso.disable")}
        destructive
        onClose={() => setDisabling(null)}
        onConfirm={() => run(() => disable.mutateAsync(disabling as Provider))}
      />
    </div>
  );
}

interface Person {
  id: string;
  email: string;
  name: string;
  status: string;
  emergency_access: boolean;
  roles: { role: string }[];
}

/** Emergency accounts keep the way back open when a provider is down; a link offer lets a local account move to a provider. */
function Accounts({ providers }: { providers: Provider[] }) {
  const people = useGet<Page<Person>>("/api/v1/users", { limit: 200 });
  const admins = (people.data?.items ?? []).filter((u) => u.status === "active" && u.roles.some((r) => r.role === "tenant_admin"));
  const emergency = useWrite((u: Person) => api.put(`/api/v1/users/${u.id}/emergency-access`, { enabled: !u.emergency_access }), ["/api/v1/users"]);
  const [email, setEmail] = useState("");
  const [provider, setProvider] = useState("");
  const [done, setDone] = useState("");
  const offer = useWrite(
    async () => {
      const found = await api.get<Page<Person>>("/api/v1/users", { q: email.trim() });
      const u = found.items.find((x) => x.email.toLowerCase() === email.trim().toLowerCase());
      if (!u) throw new Error(t("sso.link.unknown"));
      await api.post(`/api/v1/users/${u.id}/identity-offers`, { provider: provider || providers[0]?.id });
      return u.email;
    },
    [],
    (address) => {
      setDone(address);
      setEmail("");
    },
  );
  const columns: Column<Person>[] = [
    { key: "name", header: t("sso.col.name"), sticky: true, cell: (u) => u.name },
    { key: "email", header: t("sso.accounts.email"), cell: (u) => u.email, hideBelow: "md" },
    { key: "state", header: t("sso.col.status"), cell: (u) => (u.emergency_access ? <Badge tone="good">{t("sso.accounts.emergency")}</Badge> : null) },
    {
      key: "act",
      header: t("sso.col.actions"),
      cell: (u) => (
        <Button size="sm" onClick={() => emergency.mutate(u)}>
          {u.emergency_access ? t("sso.accounts.release") : t("sso.accounts.name")}
        </Button>
      ),
    },
  ];
  return (
    <Card>
      <CardHeader title={t("sso.accounts.title")} description={t("sso.accounts.intro")} />
      <CardBody>
        <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
          {emergency.error ? <InlineError error={emergency.error} /> : null}
          <DataTable rows={admins} columns={columns} rowKey={(u) => u.id} caption={t("sso.accounts.title")} loading={people.isLoading} error={people.error} />
          {providers.length ? (
            <div className="flex flex-wrap items-end gap-2">
              <Field label={t("sso.link.email")}>{(f) => <Input {...f} type="email" value={email} onChange={(e) => setEmail(e.target.value)} />}</Field>
              <Field label={t("sso.link.provider")}>
                {(f) => (
                  <Select {...f} value={provider || providers[0]?.id} onChange={(e) => setProvider(e.target.value)}>
                    {providers.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
              <Button disabled={!email.trim()} loading={offer.isPending} onClick={() => offer.mutate(undefined)}>
                {t("sso.link.allow")}
              </Button>
            </div>
          ) : null}
          {offer.error ? <InlineError error={offer.error} /> : null}
          {done ? <Banner tone="good">{t("sso.link.done", { email: done })}</Banner> : null}
        </div>
      </CardBody>
    </Card>
  );
}

function TestPanel({ id }: { id: string }) {
  const r = useGet<TestResult>(`/api/v1/sso-tests/${id}`);
  if (r.isLoading) return null;
  if (r.error) return <InlineError error={r.error} />;
  const x = r.data as TestResult;
  return (
    <Card>
      <CardHeader title={t("sso.test.title")} />
      <CardBody>
        <Banner tone="info">{t("sso.test.once")}</Banner>
        <dl className="my-4 grid gap-x-6 gap-y-1 text-data wrap-anywhere sm:grid-cols-[max-content_minmax(0,1fr)] [&>dt]:text-muted-foreground">
          <dt>{t("sso.test.subject")}</dt>
          <dd className="font-mono">{x.subject}</dd>
          <dt>{t("sso.test.email")}</dt>
          <dd>{x.email ?? ""}</dd>
          <dt>{t("sso.test.groups")}</dt>
          <dd>{x.groups.join(", ")}</dd>
          <dt>{t("sso.test.factor")}</dt>
          <dd>{x.second_factor ? t("sso.test.yes") : t("sso.test.no")}</dd>
          <dt>{t("sso.test.resolves")}</dt>
          <dd>{t(`sso.resolves.${x.resolves}` as MessageKey)}</dd>
        </dl>
        {x.problems.length ? (
          <Banner tone="caution" title={t("sso.test.problems")}>
            {x.problems.join(" ")}
          </Banner>
        ) : null}
        <h3 className="mt-4 font-medium">{t("sso.test.claims")}</h3>
        <ul className="font-mono text-data wrap-anywhere">
          {Object.entries(x.claims).map(([k, v]) => (
            <li key={k}>
              {k}: {v.join(", ")}
            </li>
          ))}
        </ul>
      </CardBody>
    </Card>
  );
}

function AddProvider({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const [kind, setKind] = useState<"oidc" | "saml">("oidc");
  const [name, setName] = useState("");
  const [domains, setDomains] = useState("");
  const [issuer, setIssuer] = useState("");
  const [clientId, setClientId] = useState("");
  const [secret, setSecret] = useState("");
  const [metaUrl, setMetaUrl] = useState("");
  const [metaXml, setMetaXml] = useState("");
  const create = useWrite(
    () => {
      const body: Record<string, unknown> = { kind, name: name.trim(), domains: domains.split(",").map((d) => d.trim()).filter(Boolean) };
      if (kind === "oidc") Object.assign(body, { oidc: { issuer: issuer.trim(), client_id: clientId.trim() }, client_secret: secret });
      else Object.assign(body, { saml: { metadata_url: metaUrl.trim() || undefined }, metadata_xml: metaXml || undefined });
      return api.post<Provider>(PROVIDERS, body);
    },
    [PROVIDERS],
    onDone,
  );
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={t("sso.add")}
      wide
      footer={
        <Button variant="primary" loading={create.isPending} disabled={!name.trim()} onClick={() => create.mutate(undefined)}>
          {t("sso.form.create")}
        </Button>
      }
    >
      <div className="grid gap-4">
        <Field label={t("sso.form.kind")}>
          {(p) => (
            <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as "oidc" | "saml")}>
              <option value="oidc">{t("sso.kind.oidc")}</option>
              <option value="saml">{t("sso.kind.saml")}</option>
            </Select>
          )}
        </Field>
        <Field label={t("sso.form.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <Field label={t("sso.form.domains")}>{(p) => <Input {...p} value={domains} onChange={(e) => setDomains(e.target.value)} />}</Field>
        {kind === "oidc" ? (
          <>
            <Field label={t("sso.form.issuer")}>{(p) => <Input {...p} value={issuer} onChange={(e) => setIssuer(e.target.value)} />}</Field>
            <Field label={t("sso.form.clientId")}>{(p) => <Input {...p} value={clientId} onChange={(e) => setClientId(e.target.value)} />}</Field>
            <Field label={t("sso.form.clientSecret")}>{(p) => <Input {...p} type="password" autoComplete="off" value={secret} onChange={(e) => setSecret(e.target.value)} />}</Field>
          </>
        ) : (
          <>
            <Field label={t("sso.form.metadataUrl")}>{(p) => <Input {...p} value={metaUrl} onChange={(e) => setMetaUrl(e.target.value)} />}</Field>
            <Field label={t("sso.form.metadataXml")}>{(p) => <Textarea {...p} rows={5} value={metaXml} onChange={(e) => setMetaXml(e.target.value)} />}</Field>
          </>
        )}
        {create.error ? <InlineError error={create.error} /> : null}
      </div>
    </Dialog>
  );
}

function Mappings({ providers }: { providers: Provider[] }) {
  const [scope, setScope] = useState("scim");
  const [text, setText] = useState<string | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [saved, setSaved] = useState(false);
  const current = useGet<{ mappings: { group: string; role: string }[] }>(`/api/v1/identity-mappings/${scope}`);
  const shown = text ?? (current.data?.mappings ?? []).map((m) => `${m.group} = ${m.role}`).join("\n");
  const parse = () => {
    const out: { group: string; role: string }[] = [];
    for (const line of shown.split("\n")) {
      if (!line.trim()) continue;
      const i = line.lastIndexOf("=");
      if (i < 1) throw new Error(t("sso.mapping.line"));
      out.push({ group: line.slice(0, i).trim(), role: line.slice(i + 1).trim() });
    }
    return out;
  };
  const go = (fn: (m: { group: string; role: string }[]) => Promise<unknown>) => {
    setError(null);
    setSaved(false);
    try {
      fn(parse()).catch(setError);
    } catch (e) {
      setError(e);
    }
  };
  return (
    <Card>
      <CardHeader title={t("sso.mapping.title")} description={t("sso.mapping.intro")} />
      <CardBody>
        <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
        <Field label={t("sso.mapping.for")}>
          {(p) => (
            <Select {...p} value={scope} onChange={(e) => { setScope(e.target.value); setText(null); setPreview(null); }}>
              <option value="scim">{t("sso.mapping.scim")}</option>
              {providers.map((p2) => (
                <option key={p2.id} value={p2.id}>
                  {p2.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("sso.mapping.title")}>{(p) => <Textarea {...p} rows={6} className="font-mono" value={shown} onChange={(e) => setText(e.target.value)} />}</Field>
        {error ? <InlineError error={error} /> : null}
        {preview ? (
          <Banner tone={preview.would_lock_out ? "bad" : "info"}>
            {t("sso.mapping.effect", { changed: preview.people_changed, checked: preview.people_checked, gains: preview.roles_gained, losses: preview.roles_lost })}
            {preview.would_lock_out ? ` ${t("sso.mapping.lockout")}` : ""}
          </Banner>
        ) : null}
        {saved ? <Banner tone="good">{t("sso.mapping.saved")}</Banner> : null}
        <div className="flex gap-2">
          <Button onClick={() => go((m) => api.post<Preview>(`/api/v1/identity-mappings/${scope}/preview`, { mappings: m }).then(setPreview))}>{t("sso.mapping.preview")}</Button>
          <Button variant="primary" onClick={() => go((m) => api.put(`/api/v1/identity-mappings/${scope}`, { mappings: m }).then(() => { setSaved(true); setText(null); void current.refetch(); }))}>
            {t("sso.mapping.save")}
          </Button>
        </div>
        </div>
      </CardBody>
    </Card>
  );
}

function Credentials() {
  const list = useGet<Page<Credential>>("/api/v1/scim-credentials");
  const [name, setName] = useState("");
  const [secret, setSecret] = useState<string | null>(null);
  const create = useWrite(() => api.post<{ value: string }>("/api/v1/scim-credentials", { name: name.trim(), days: 365 }), ["/api/v1/scim-credentials"], (r) => { setSecret(r.value); setName(""); });
  const revoke = useWrite((c: Credential) => api.del(`/api/v1/scim-credentials/${c.id}`), ["/api/v1/scim-credentials"]);
  const columns: Column<Credential>[] = [
    { key: "name", header: t("sso.scim.name"), sticky: true, cell: (c) => c.name },
    { key: "used", header: t("sso.scim.used"), cell: (c) => (c.last_used_at ? <Time value={c.last_used_at} /> : t("sso.scim.never")) },
    { key: "act", header: t("sso.col.actions"), cell: (c) => (c.revoked_at ? null : <Button size="sm" variant="destructive-outline" onClick={() => revoke.mutate(c)}>{t("sso.scim.revoke")}</Button>) },
  ];
  return (
    <Card>
      <CardHeader title={t("sso.scim.title")} description={t("sso.scim.intro")} />
      <CardBody>
        <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
        <div className="flex flex-wrap items-end gap-2">
          <Field label={t("sso.scim.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
          <Button variant="primary" disabled={!name.trim()} loading={create.isPending} onClick={() => create.mutate(undefined)}>
            {t("sso.scim.create")}
          </Button>
        </div>
        {create.error ? <InlineError error={create.error} /> : null}
        <DataTable rows={list.data?.items ?? []} columns={columns} rowKey={(c) => c.id} caption={t("sso.scim.title")} loading={list.isLoading} error={list.error} empty={<EmptyState title={t("sso.scim.none")} />} />
        <OneTimeSecret open={secret !== null} title={t("sso.scim.secretTitle")} body={t("sso.scim.secretBody")} label={t("sso.scim.secretLabel")} value={secret ?? ""} onDone={() => setSecret(null)} />
        </div>
      </CardBody>
    </Card>
  );
}
