import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Route, Routes } from "react-router-dom";
import { Plus } from "lucide-react";
import { sessionKey, useSession, type SessionBody } from "@/auth/session";
import { DataTable, Time, type Column } from "@/components/data";
import { ConfirmDialog, Dialog } from "@/components/Dialog";
import { EmptyState, InlineError } from "@/components/feedback";
import { OneTimeSecret } from "@/components/OneTimeSecret";
import { PageHeader, Tabs } from "@/components/page";
import { ThemeToggle } from "@/components/ThemeToggle";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { useGet, useWrite } from "@/lib/query";
import { t } from "@/i18n";
import { Contacts } from "./Contacts";
import { EnrollFlow } from "@/pages/auth/EnrollFlow";

export function Account() {
  return (
    <div>
      <PageHeader title={t("account.title")} />
      <Tabs
        label={t("account.nav")}
        items={[
          { to: "/account", label: t("account.menu.profile"), end: true },
          { to: "/account/password", label: t("account.menu.password") },
          { to: "/account/factor", label: t("account.menu.factor") },
          { to: "/account/contacts", label: t("ct.title") },
          { to: "/account/sessions", label: t("account.menu.sessions") },
          { to: "/account/tokens", label: t("account.menu.tokens") },
          { to: "/account/appearance", label: t("account.menu.appearance") },
        ]}
      />
      <Routes>
        <Route index element={<Profile />} />
        <Route path="password" element={<Password />} />
        <Route path="factor" element={<Factor />} />
        <Route path="contacts" element={<Contacts />} />
        <Route path="sessions" element={<Sessions />} />
        <Route path="tokens" element={<Tokens />} />
        <Route path="appearance" element={<Appearance />} />
      </Routes>
    </div>
  );
}

function validZone(z: string): boolean {
  try {
    new Intl.DateTimeFormat(undefined, { timeZone: z });
    return true;
  } catch {
    return false;
  }
}

function Profile() {
  const { session } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const [name, setName] = useState(session?.user.name ?? "");
  const [zone, setZone] = useState(session?.user.time_zone ?? "UTC");
  const m = useWrite<void, void>(() => api.patch<void>("/api/v1/me", { name: name.trim(), time_zone: zone.trim() }), [], () => {
    qc.setQueryData<SessionBody | null>(sessionKey, (s) => (s ? { ...s, user: { ...s.user, name: name.trim(), time_zone: zone.trim() } } : s));
    toast(t("account.profile.saved"));
  });
  const zoneBad = !validZone(zone.trim());
  return (
    <Card>
      <CardHeader title={t("account.profile.title")} description={t("account.profile.intro")} />
      <CardBody>
        <form className="grid max-w-xl gap-4" onSubmit={(e) => { e.preventDefault(); if (name.trim() && !zoneBad) m.mutate(); }}>
          <Field label={t("account.profile.email")} hint={t("account.profile.emailHint")}>{(p) => <Input {...p} value={session?.user.email ?? ""} readOnly />}</Field>
          <Field label={t("account.profile.name")}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}</Field>
          <Field label={t("account.profile.zone")} hint={t("account.profile.zoneHint")} error={zoneBad ? t("account.profile.zoneInvalid") : undefined}>{(p) => <Input {...p} value={zone} onChange={(e) => setZone(e.target.value)} />}</Field>
          <div>
            <p className="text-data font-medium">{t("account.profile.roles")}</p>
            <p className="mt-1 flex flex-wrap gap-1">{session?.roles.length ? session.roles.map((r) => <Badge key={r}>{r}</Badge>) : <span className="text-data text-muted-foreground">{t("account.profile.noRoles")}</span>}</p>
          </div>
          <InlineError error={m.error} />
          <div><Button type="submit" variant="primary" loading={m.isPending} disabled={!name.trim() || zoneBad}>{t("account.profile.save")}</Button></div>
        </form>
      </CardBody>
    </Card>
  );
}

function Password() {
  const toast = useToast();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [tried, setTried] = useState(false);
  const m = useWrite<void, void>(() => api.post<void>("/api/v1/me/password", { current, new: next }, { idempotent: false }), [], () => {
    toast(t("account.password.done"));
    setCurrent("");
    setNext("");
    setAgain("");
    setTried(false);
  });
  const short = next.length < 12;
  const mismatch = next !== again;
  const wrong = m.error instanceof ApiError && m.error.code === "wrong_credentials";
  return (
    <Card>
      <CardHeader title={t("account.password.title")} description={t("account.password.intro")} />
      <CardBody>
        <form className="grid max-w-xl gap-4" onSubmit={(e) => { e.preventDefault(); setTried(true); if (!short && !mismatch && current) m.mutate(); }}>
          <Field label={t("account.password.current")} error={wrong ? t("account.password.wrong") : undefined}>{(p) => <Input {...p} type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />}</Field>
          <Field label={t("auth.passwordNew")} hint={t("auth.passwordHint")} error={tried && short ? t("auth.passwordShort") : undefined}>{(p) => <Input {...p} type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />}</Field>
          <Field label={t("auth.passwordConfirm")} error={tried && mismatch ? t("auth.passwordMismatch") : undefined}>{(p) => <Input {...p} type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} />}</Field>
          {!wrong ? <InlineError error={m.error} /> : null}
          <div><Button type="submit" variant="primary" loading={m.isPending}>{t("account.password.submit")}</Button></div>
        </form>
      </CardBody>
    </Card>
  );
}

function Factor() {
  const { session, refresh } = useSession();
  const state = session?.second_factor ?? "not_applicable";
  const [setup, setSetup] = useState(false);
  const on = state === "verified";
  return (
    <Card>
      <CardHeader title={t("account.factor.title")} />
      <CardBody className="grid gap-4">
        <p className="text-body font-medium">{on ? t("account.factor.on") : t("account.factor.off")}</p>
        <p className="text-data text-muted-foreground">{on ? t("account.factor.onBody") : t("account.factor.offBody")}</p>
        <p className="text-data text-muted-foreground">{t(`account.factor.state.${state === "verified" ? "verified" : state === "optional" ? "optional" : "not_applicable"}`)}</p>
        {!on && !setup ? <div><Button variant="primary" onClick={() => setSetup(true)}>{t("account.factor.setup")}</Button></div> : null}
        {setup ? <EnrollFlow onDone={async () => { setSetup(false); await refresh(); }} /> : null}
      </CardBody>
    </Card>
  );
}

function Sessions() {
  const toast = useToast();
  const list = useGet<Page<Schemas["Session"]>>("/api/v1/me/sessions");
  const [ending, setEnding] = useState<Schemas["Session"] | null>(null);
  const end = useWrite<void, void>(() => api.del(`/api/v1/me/sessions/${ending?.id}`), ["/api/v1/me/sessions"], () => {
    toast(t("account.sessions.ended"));
    setEnding(null);
  });
  const cols: Column<Schemas["Session"]>[] = [
    { key: "dev", header: t("account.sessions.col.device"), sticky: true, cell: (s) => <div className="max-w-xs min-w-40 break-words">{s.user_agent || "-"} {s.current ? <Badge tone="good">{t("account.sessions.current")}</Badge> : null}</div> },
    { key: "addr", header: t("account.sessions.col.address"), hideBelow: "sm", cell: (s) => <span className="font-mono text-data">{s.address}</span> },
    { key: "start", header: t("account.sessions.col.started"), hideBelow: "md", cell: (s) => <Time value={s.created_at} /> },
    { key: "seen", header: t("account.sessions.col.seen"), cell: (s) => <Time value={s.last_seen_at} relativeToo /> },
    { key: "ends", header: t("account.sessions.col.ends"), hideBelow: "lg", cell: (s) => <Time value={s.expires_at} /> },
    { key: "act", header: <span className="sr-only">{t("account.sessions.end")}</span>, cell: (s) => (s.current ? null : <Button size="sm" variant="destructive-outline" onClick={() => setEnding(s)}>{t("account.sessions.end")}</Button>) },
  ];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("account.sessions.intro")}</p>
      <Card><DataTable rows={list.data?.items ?? []} columns={cols} rowKey={(s) => s.id} caption={t("account.sessions.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} /></Card>
      {ending ? <ConfirmDialog open onClose={() => setEnding(null)} onConfirm={() => end.mutate()} title={t("account.sessions.end.title")} body={t("account.sessions.end.body")} confirmLabel={t("account.sessions.end")} destructive loading={end.isPending} error={<InlineError error={end.error} />} /> : null}
    </div>
  );
}

function Tokens() {
  const { session } = useSession();
  const toast = useToast();
  const list = useGet<Page<Schemas["APIToken"]>>("/api/v1/me/tokens");
  const [creating, setCreating] = useState(false);
  const [secret, setSecret] = useState<{ name: string; value: string } | null>(null);
  const [revoking, setRevoking] = useState<Schemas["APIToken"] | null>(null);
  const revoke = useWrite<void, void>(() => api.del(`/api/v1/me/tokens/${revoking?.id}`), ["/api/v1/me/tokens"], () => {
    toast(t("account.tokens.revoked"));
    setRevoking(null);
  });
  const cols: Column<Schemas["APIToken"]>[] = [
    { key: "name", header: t("account.tokens.col.name"), sticky: true, cell: (x) => <span className="font-medium">{x.name}</span> },
    { key: "perm", header: t("account.tokens.col.permissions"), hideBelow: "md", cell: (x) => <span className="flex flex-wrap gap-1">{x.permissions.map((p) => <Badge key={p} className="font-mono">{p}</Badge>)}</span> },
    { key: "exp", header: t("account.tokens.col.expires"), cell: (x) => <Time value={x.expires_at} /> },
    { key: "used", header: t("account.tokens.col.used"), hideBelow: "sm", cell: (x) => <Time value={x.last_used_at} relativeToo /> },
    { key: "act", header: <span className="sr-only">{t("account.tokens.revoke")}</span>, cell: (x) => <Button size="sm" variant="destructive-outline" onClick={() => setRevoking(x)} aria-label={`${t("account.tokens.revoke")}: ${x.name}`}>{t("account.tokens.revoke")}</Button> },
  ];
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-body text-muted-foreground">{t("account.tokens.intro")}</p>
        <Button variant="primary" onClick={() => setCreating(true)}><Plus className="size-4" aria-hidden />{t("account.tokens.new")}</Button>
      </div>
      <Card><DataTable rows={list.data?.items ?? []} columns={cols} rowKey={(x) => x.id} caption={t("account.tokens.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("account.tokens.empty")} />} /></Card>
      {creating ? <TokenForm permissions={[...(session?.permissions ?? [])]} onClose={() => setCreating(false)} onDone={(name, value) => setSecret({ name, value })} /> : null}
      {revoking ? <ConfirmDialog open onClose={() => setRevoking(null)} onConfirm={() => revoke.mutate()} title={t("account.tokens.revoke.title", { name: revoking.name })} body={t("account.tokens.revoke.body")} confirmLabel={t("account.tokens.revoke")} destructive loading={revoke.isPending} error={<InlineError error={revoke.error} />} /> : null}
      <OneTimeSecret open={!!secret} title={t("account.tokens.done.title")} body={t("account.tokens.done.body")} label={t("account.tokens.done.label", { name: secret?.name ?? "" })} value={secret?.value ?? ""} onDone={() => setSecret(null)} />
    </div>
  );
}

function TokenForm({ permissions, onClose, onDone }: { permissions: string[]; onClose: () => void; onDone: (name: string, value: string) => void }) {
  const [name, setName] = useState("");
  const [days, setDays] = useState("30");
  const [picked, setPicked] = useState<string[]>([]);
  const [tried, setTried] = useState(false);
  const m = useWrite<void, Schemas["NewToken"]>(
    () => api.post<Schemas["NewToken"]>("/api/v1/me/tokens", { name: name.trim(), days: Number(days), permissions: picked }),
    ["/api/v1/me/tokens"],
    (out) => {
      onDone(out.name, out.value);
      onClose();
    },
  );
  const bad = !name.trim() || !picked.length || !(Number(days) >= 1 && Number(days) <= 366);
  return (
    <Dialog open onClose={onClose} wide title={t("account.tokens.new")} footer={<><Button onClick={onClose}>{t("action.cancel")}</Button><Button variant="primary" loading={m.isPending} onClick={() => { setTried(true); if (!bad) m.mutate(); }}>{t("account.tokens.form.create")}</Button></>}>
      <form className="grid gap-4" onSubmit={(e) => e.preventDefault()}>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("account.tokens.form.name")} hint={t("account.tokens.form.nameHint")} error={tried && !name.trim() ? t("field.required") : undefined}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}</Field>
          <Field label={t("account.tokens.form.days")} hint={t("account.tokens.form.daysHint")}>{(p) => <Input {...p} type="number" min={1} max={366} value={days} onChange={(e) => setDays(e.target.value)} />}</Field>
        </div>
        <fieldset className="grid gap-2">
          <legend className="text-data font-medium">{t("account.tokens.form.permissions")}</legend>
          <p className="text-caption text-muted-foreground">{t("account.tokens.form.permissionsHint")}</p>
          <div className="grid max-h-64 gap-x-4 gap-y-1 overflow-y-auto sm:grid-cols-2">
            {permissions.map((p) => <Checkbox key={p} label={<span className="font-mono text-data">{p}</span>} checked={picked.includes(p)} onChange={(e) => setPicked(e.target.checked ? [...picked, p] : picked.filter((x) => x !== p))} />)}
          </div>
          {tried && !picked.length ? <p className="text-caption font-medium text-destructive">{t("field.required")}</p> : null}
        </fieldset>
        <InlineError error={m.error} />
      </form>
    </Dialog>
  );
}

function Appearance() {
  return (
    <Card>
      <CardHeader title={t("account.appearance.title")} description={t("account.appearance.intro")} />
      <CardBody className="grid gap-3">
        <p className="text-data font-medium">{t("account.appearance.choose")}</p>
        <div><ThemeToggle /></div>
      </CardBody>
    </Card>
  );
}
