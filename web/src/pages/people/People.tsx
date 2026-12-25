import { useState } from "react";
import { Route, Routes } from "react-router-dom";
import { Lock, Plus, Trash2 } from "lucide-react";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, StatusBadge, Time, type Column } from "@/components/data";
import { ConfirmDialog, Dialog } from "@/components/Dialog";
import { Banner, Denied, EmptyState, InlineError, NeedsRole } from "@/components/feedback";
import { OneTimeSecret } from "@/components/OneTimeSecret";

import { PageHeader, Tabs } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, Checkbox, Field, Input, Select, Textarea } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { useGet, useList, useWrite } from "@/lib/query";
import { t } from "@/i18n";

type User = Schemas["User"];
type Role = Schemas["Role"];
type Svc = Schemas["ServiceIdentity"];

export function People() {
  const { can } = useSession();
  if (!(can("users.read") || can("services.read") || can("roles.manage"))) return <Denied permission="users.read" />;
  return (
    <div>
      <PageHeader title={t("people.title")} intro={t("people.intro")} />
      <Tabs
        label={t("people.nav")}
        items={[
          { to: "/people", label: t("people.tab.users"), end: true },
          { to: "/people/roles", label: t("people.tab.roles") },
          { to: "/people/services", label: t("people.tab.services") },
        ]}
      />
      <Routes>
        <Route index element={<Users />} />
        <Route path="roles" element={<Roles />} />
        <Route path="services" element={<Services />} />
      </Routes>
    </div>
  );
}

function useRoles() {
  return useGet<Page<Role>>("/api/v1/roles");
}

function Users() {
  const { can, session } = useSession();
  const [q, setQ] = useState("");
  const list = useList<User>(can("users.read") ? "/api/v1/users" : null, { q });
  const [invite, setInvite] = useState(false);
  const [link, setLink] = useState<{ name: string; url: string; expires: string } | null>(null);
  const [editing, setEditing] = useState<User | null>(null);
  const [status, setStatus] = useState<{ user: User; to: "active" | "suspended" | "departed" } | null>(null);
  const [reset, setReset] = useState<User | null>(null);
  if (!can("users.read")) return <Denied permission="users.read" />;
  const cols: Column<User>[] = [
    {
      key: "name",
      header: t("users.col.name"),
      sticky: true,
      cell: (u) => (
        <div className="min-w-44">
          <p className="font-medium">{u.name} {u.id === session?.user.id ? <span className="text-muted-foreground">{t("users.you")}</span> : null}</p>
          <p className="text-caption text-muted-foreground break-all">{u.email}</p>
        </div>
      ),
    },
    {
      key: "roles",
      header: t("users.col.roles"),
      hideBelow: "md",
      cell: (u) =>
        u.roles.length ? (
          <span className="flex flex-wrap gap-1">
            {u.roles.map((r, i) => (
              <Badge key={i}>{r.scope_type === "tenant" ? r.role : t("users.scoped", { role: r.role, scope: r.scope_id ?? r.scope_type })}</Badge>
            ))}
          </span>
        ) : (
          <span className="text-muted-foreground">{t("users.noRoles")}</span>
        ),
    },
    { key: "status", header: t("users.col.status"), cell: (u) => <StatusBadge status={u.status} /> },
    { key: "factor", header: t("users.col.factor"), hideBelow: "lg", cell: (u) => (u.second_factor ? t("users.factor.on") : t("users.factor.off")) },
    { key: "signin", header: t("users.col.signin"), hideBelow: "lg", cell: (u) => <Time value={u.last_sign_in_at} relativeToo /> },
    {
      key: "act",
      header: <span className="sr-only">{t("users.manage")}</span>,
      cell: (u) => (
        <div className="flex flex-wrap gap-2">
          {can("roles.manage") && u.status !== "departed" ? <Button size="sm" onClick={() => setEditing(u)} aria-label={`${t("people.tab.roles")}: ${u.name}`}>{t("people.tab.roles")}</Button> : null}
          {can("users.manage") && u.id !== session?.user.id ? (
            <>
              {u.status === "active" ? <Button size="sm" onClick={() => setStatus({ user: u, to: "suspended" })} aria-label={`${t("status.suspend")}: ${u.name}`}>{t("status.suspend")}</Button> : null}
              {u.status === "suspended" ? <Button size="sm" onClick={() => setStatus({ user: u, to: "active" })} aria-label={`${t("status.reactivate")}: ${u.name}`}>{t("status.reactivate")}</Button> : null}
              {u.status !== "departed" ? <Button size="sm" variant="destructive-outline" onClick={() => setStatus({ user: u, to: "departed" })} aria-label={`${t("status.depart")}: ${u.name}`}>{t("status.depart")}</Button> : null}
              {u.second_factor && u.status !== "departed" ? <Button size="sm" onClick={() => setReset(u)} aria-label={`${t("factor.reset")}: ${u.name}`}>{t("factor.reset")}</Button> : null}
            </>
          ) : null}
        </div>
      ),
    },
  ];
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Field label={t("users.search")} className="min-w-64">{(p) => <Input {...p} type="search" value={q} onChange={(e) => setQ(e.target.value)} />}</Field>
        {can("users.manage") ? (
          <Button variant="primary" onClick={() => setInvite(true)}>
            <Plus className="size-4" aria-hidden />
            {t("users.invite")}
          </Button>
        ) : (
          <NeedsRole permission="users.manage" />
        )}
      </div>
      <Card>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(u) => u.id}
          caption={t("users.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={<EmptyState title={t("users.empty")} />}
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
      {invite ? <InviteDialog onClose={() => setInvite(false)} onDone={(l) => setLink(l)} /> : null}
      {editing ? <RolesDialog user={editing} onClose={() => setEditing(null)} /> : null}
      {status ? <StatusDialog {...status} onClose={() => setStatus(null)} /> : null}
      {reset ? <ResetDialog user={reset} onClose={() => setReset(null)} /> : null}
      <OneTimeSecret open={!!link} title={t("invite.done.title", { name: link?.name ?? "" })} body={t("invite.done.body", { name: link?.name ?? "" })} label={t("invite.done.label")} value={link?.url ?? ""} onDone={() => setLink(null)} />
    </div>
  );
}

function InviteDialog({ onClose, onDone }: { onClose: () => void; onDone: (l: { name: string; url: string; expires: string }) => void }) {
  const roles = useRoles();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [picked, setPicked] = useState<string[]>(["viewer"]);
  const [tried, setTried] = useState(false);
  const m = useWrite<void, Schemas["UserInvited"]>(
    () => api.post<Schemas["UserInvited"]>("/api/v1/users", { name: name.trim(), email: email.trim(), roles: picked.map((r) => ({ role: r, scope_type: "tenant" })) }),
    ["/api/v1/users"],
    (out) => {
      onDone({ name: out.user.name, url: `${window.location.origin}/invite#${out.token}`, expires: out.expires_at });
      onClose();
    },
  );
  const emailOk = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
  return (
    <Dialog open onClose={onClose} wide title={t("invite.dialog.title")} footer={<><Button onClick={onClose}>{t("action.cancel")}</Button><Button variant="primary" loading={m.isPending} onClick={() => { setTried(true); if (name.trim() && emailOk) m.mutate(); }}>{t("invite.submit")}</Button></>}>
      <form className="grid gap-4" onSubmit={(e) => e.preventDefault()}>
        <p className="text-body text-muted-foreground">{t("invite.dialog.intro")}</p>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("invite.name")} error={tried && !name.trim() ? t("field.required") : undefined}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}</Field>
          <Field label={t("invite.email")} error={tried && !emailOk ? t("field.required") : undefined}>{(p) => <Input {...p} type="email" value={email} onChange={(e) => setEmail(e.target.value)} maxLength={320} />}</Field>
        </div>
        <fieldset className="grid gap-2">
          <legend className="text-data font-medium">{t("invite.roles")}</legend>
          <p className="text-caption text-muted-foreground">{t("invite.rolesHint")}</p>
          <div className="grid gap-2 sm:grid-cols-2">
            {(roles.data?.items ?? []).filter((r) => !r.platform).map((r) => (
              <Checkbox key={r.id} label={<>{r.name} {r.privileged ? <Lock className="inline size-3.5" aria-label={t("invite.privileged")} /> : null}</>} hint={r.description} checked={picked.includes(r.id)} onChange={(e) => setPicked(e.target.checked ? [...picked, r.id] : picked.filter((x) => x !== r.id))} />
            ))}
          </div>
        </fieldset>
        <InlineError error={m.error} />
      </form>
    </Dialog>
  );
}

function RolesDialog({ user, onClose }: { user: User; onClose: () => void }) {
  const toast = useToast();
  const { session } = useSession();
  const roles = useRoles();
  const sites = useGet<Page<Schemas["Site"]>>("/api/v1/sites");
  const sources = useGet<Page<Schemas["Source"]>>("/api/v1/sources", { limit: 200 });
  const [rows, setRows] = useState<Schemas["RoleGrant"][]>(user.roles.map((r) => ({ role: r.role, scope_type: r.scope_type, scope_id: r.scope_id, expires_at: r.expires_at, reason: r.reason })));
  const m = useWrite<void, User>(
    () => api.put<User>(`/api/v1/users/${user.id}/roles`, { roles: rows.map((r) => ({ role: r.role, scope_type: r.scope_type, scope_id: r.scope_type === "tenant" ? undefined : r.scope_id, expires_at: r.expires_at || undefined, reason: r.reason || undefined })) }),
    ["/api/v1/users"],
    () => {
      toast(t("roles.saved"));
      onClose();
    },
  );
  const set = (i: number, patch: Partial<Schemas["RoleGrant"]>) => setRows(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const own = user.id === session?.user.id;
  const names = [...new Set(rows.map((r) => r.role))].join(", ");
  return (
    <Dialog open onClose={onClose} wide title={t("roles.dialog.title", { name: user.name })} footer={<><Button onClick={onClose}>{t("action.cancel")}</Button><Button variant="primary" loading={m.isPending} disabled={own} onClick={() => m.mutate()}>{t("roles.save")}</Button></>}>
      <div className="grid gap-4">
        <p className="text-body text-muted-foreground">{t("roles.dialog.intro")}</p>
        {own ? <Banner tone="caution">{t("roles.own")}</Banner> : null}
        {rows.map((r, i) => (
          <div key={i} className="grid gap-3 rounded-panel border border-border p-3 sm:grid-cols-2">
            <Field label={t("roles.col.role")}>
              {(p) => (
                <Select {...p} value={r.role} onChange={(e) => set(i, { role: e.target.value })}>
                  {(roles.data?.items ?? []).filter((x) => !x.platform).map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
                </Select>
              )}
            </Field>
            <Field label={t("roles.scope")}>
              {(p) => (
                <Select {...p} value={r.scope_type} onChange={(e) => set(i, { scope_type: e.target.value, scope_id: undefined })}>
                  <option value="tenant">{t("roles.scope.tenant")}</option>
                  <option value="site">{t("roles.scope.site")}</option>
                  <option value="source">{t("roles.scope.source")}</option>
                </Select>
              )}
            </Field>
            {r.scope_type !== "tenant" ? (
              <Field label={t("roles.scopeWhich")}>
                {(p) => (
                  <Select {...p} value={r.scope_id ?? ""} onChange={(e) => set(i, { scope_id: e.target.value })}>
                    <option value="" />
                    {(r.scope_type === "site" ? (sites.data?.items ?? []) : (sources.data?.items ?? [])).map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
                  </Select>
                )}
              </Field>
            ) : null}
            <Field label={t("roles.expires")} hint={t("roles.expiresHint")} optional>{(p) => <Input {...p} type="date" value={r.expires_at ? r.expires_at.slice(0, 10) : ""} onChange={(e) => set(i, { expires_at: e.target.value ? new Date(e.target.value).toISOString() : undefined })} />}</Field>
            <Field label={t("roles.reason")} hint={t("roles.reasonHint")} optional>{(p) => <Input {...p} value={r.reason ?? ""} onChange={(e) => set(i, { reason: e.target.value })} />}</Field>
            <div className="sm:col-span-2">
              <Button size="sm" variant="ghost" onClick={() => setRows(rows.filter((_, j) => j !== i))}>
                <Trash2 className="size-4" aria-hidden />
                {t("roles.remove")}
              </Button>
            </div>
          </div>
        ))}
        <div>
          <Button size="sm" onClick={() => setRows([...rows, { role: "viewer", scope_type: "tenant" }])}>
            <Plus className="size-4" aria-hidden />
            {t("roles.add")}
          </Button>
        </div>
        <p className="rounded-control bg-muted/60 p-3 text-data">{rows.length ? t("roles.effect", { name: user.name, roles: names }) : t("roles.effectNone", { name: user.name })}</p>
        <InlineError error={m.error} />
      </div>
    </Dialog>
  );
}

function StatusDialog({ user, to, onClose }: { user: User; to: "active" | "suspended" | "departed"; onClose: () => void }) {
  const toast = useToast();
  const [reason, setReason] = useState("");
  const key = to === "active" ? "reactivate" : to === "suspended" ? "suspend" : "depart";
  const m = useWrite<void, User>(() => api.post<User>(`/api/v1/users/${user.id}/status`, { status: to, reason: reason.trim() }), ["/api/v1/users"], () => {
    toast(t("status.done", { status: t(`status.${to}`).toLowerCase() }));
    onClose();
  });
  const last = m.error instanceof ApiError && m.error.code === "last_administrator";
  return (
    <ConfirmDialog open onClose={onClose} onConfirm={() => reason.trim() && m.mutate()} title={t(`status.dialog.${key}`, { name: user.name })} body={t(`status.dialog.${key}.body`)} confirmLabel={t(`status.${key}`)} destructive={to !== "active"} loading={m.isPending} error={last ? <Banner tone="caution">{t("status.lastAdmin")}</Banner> : <InlineError error={m.error} />}>
      <Field label={t("status.dialog.reason")} hint={t("status.dialog.reasonHint")}>{(p) => <Input {...p} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={200} />}</Field>
    </ConfirmDialog>
  );
}

function ResetDialog({ user, onClose }: { user: User; onClose: () => void }) {
  const toast = useToast();
  const [reason, setReason] = useState("");
  const m = useWrite<void, void>(() => api.post<void>(`/api/v1/users/${user.id}/reset-factor`, { reason: reason.trim() }), ["/api/v1/users"], () => {
    toast(t("factor.reset.done"));
    onClose();
  });
  return (
    <ConfirmDialog open onClose={onClose} onConfirm={() => reason.trim().length >= 10 && m.mutate()} title={t("factor.reset.title", { name: user.name })} body={t("factor.reset.body")} confirmLabel={t("factor.reset")} destructive loading={m.isPending} error={<InlineError error={m.error} />}>
      <Field label={t("factor.reset.reason")} hint={t("factor.reset.reasonHint")}>{(p) => <Textarea {...p} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={200} />}</Field>
    </ConfirmDialog>
  );
}

function Roles() {
  const list = useRoles();
  const [open, setOpen] = useState<string | null>(null);
  const cols: Column<Role>[] = [
    {
      key: "role",
      header: t("rolesTab.col.role"),
      sticky: true,
      cell: (r) => (
        <div className="min-w-40">
          <p className="font-medium">{r.name} {r.platform ? <Badge>{t("rolesTab.platform")}</Badge> : null}</p>
          <p className="font-mono text-caption text-muted-foreground">{r.id}</p>
          {r.privileged ? <p className="mt-1 flex items-center gap-1 text-caption text-muted-foreground"><Lock className="size-3" aria-hidden />{t("rolesTab.privileged")}</p> : null}
        </div>
      ),
    },
    { key: "what", header: t("rolesTab.col.what"), cell: (r) => r.description },
    {
      key: "perm",
      header: t("rolesTab.col.permissions"),
      hideBelow: "md",
      cell: (r) => (
        <div className="max-w-md">
          <button type="button" className="text-data text-primary underline underline-offset-2" aria-expanded={open === r.id} onClick={() => setOpen(open === r.id ? null : r.id)}>
            {open === r.id ? t("rolesTab.hidePermissions") : `${t("rolesTab.showPermissions")} (${r.permissions.length})`}
          </button>
          {open === r.id ? <p className="mt-1 flex flex-wrap gap-1">{r.permissions.map((p) => <Badge key={p} className="font-mono">{p}</Badge>)}</p> : null}
        </div>
      ),
    },
  ];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("rolesTab.intro")}</p>
      <Card><DataTable rows={list.data?.items ?? []} columns={cols} rowKey={(r) => r.id} caption={t("rolesTab.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} /></Card>
    </div>
  );
}

function Services() {
  const { can } = useSession();
  const toast = useToast();
  const [kind, setKind] = useState("");
  const list = useList<Svc>(can("services.read") ? "/api/v1/services" : null, { kind });
  const [enrol, setEnrol] = useState(false);
  const [token, setToken] = useState<{ name: string; value: string } | null>(null);
  const [rotate, setRotate] = useState<Svc | null>(null);
  const [status, setStatus] = useState<{ svc: Svc; to: "active" | "suspended" | "revoked" } | null>(null);
  if (!can("services.read")) return <Denied permission="services.read" />;
  const kinds = ["worker", "gateway", "agent", "application", "integration", "endpoint"] as const;
  const manage = can("services.manage");
  const cols: Column<Svc>[] = [
    { key: "name", header: t("svc.col.name"), sticky: true, cell: (s) => <span className="font-medium">{s.name}</span> },
    { key: "kind", header: t("svc.col.kind"), hideBelow: "sm", cell: (s) => t(`svc.kind.${s.kind as "worker"}`) },
    { key: "status", header: t("svc.col.status"), cell: (s) => <StatusBadge status={s.status} /> },
    { key: "seen", header: t("svc.col.seen"), hideBelow: "md", cell: (s) => <Time value={s.last_seen_at} relativeToo /> },
    { key: "exp", header: t("svc.col.expires"), hideBelow: "lg", cell: (s) => (s.expires_at ? <Time value={s.expires_at} /> : "") },
    {
      key: "act",
      header: <span className="sr-only">{t("users.manage")}</span>,
      cell: (s) =>
        manage && s.status !== "revoked" ? (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => setRotate(s)} aria-label={`${t("svc.rotate")}: ${s.name}`}>{t("svc.rotate")}</Button>
            {s.status === "active" ? <Button size="sm" onClick={() => setStatus({ svc: s, to: "suspended" })} aria-label={`${t("svc.suspend")}: ${s.name}`}>{t("svc.suspend")}</Button> : <Button size="sm" onClick={() => setStatus({ svc: s, to: "active" })} aria-label={`${t("svc.reactivate")}: ${s.name}`}>{t("svc.reactivate")}</Button>}
            <Button size="sm" variant="destructive-outline" onClick={() => setStatus({ svc: s, to: "revoked" })} aria-label={`${t("svc.revoke")}: ${s.name}`}>{t("svc.revoke")}</Button>
          </div>
        ) : null,
    },
  ];
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <p className="max-w-3xl text-body text-muted-foreground">{t("svc.intro")}</p>
        {manage ? <Button variant="primary" onClick={() => setEnrol(true)}><Plus className="size-4" aria-hidden />{t("svc.enrol")}</Button> : <NeedsRole permission="services.manage" />}
      </div>
      <Card>
        <form role="search" className="border-b border-border p-4" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("svc.filter.kind")} className="max-w-xs">
            {(p) => (
              <Select {...p} value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="">{t("filter.all")}</option>
                {kinds.map((k) => <option key={k} value={k}>{t(`svc.kind.${k}`)}</option>)}
              </Select>
            )}
          </Field>
        </form>
        <DataTable rows={list.items} columns={cols} rowKey={(s) => s.id} caption={t("svc.table")} loading={list.isPending} error={list.error} onRetry={() => list.refetch()} empty={<EmptyState title={t("svc.empty")}>{t("svc.empty.body")}</EmptyState>} footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null} />
      </Card>
      {enrol ? <EnrolDialog onClose={() => setEnrol(false)} onToken={(name, value) => setToken({ name, value })} /> : null}
      {rotate ? (
        <ConfirmDialog
          open
          onClose={() => setRotate(null)}
          title={t("svc.rotate.title", { name: rotate.name })}
          body={t("svc.rotate.body")}
          confirmLabel={t("svc.rotate")}
          destructive
          onConfirm={async () => {
            try {
              const out = await api.post<Schemas["ServiceToken"]>(`/api/v1/services/${rotate.id}/rotate`);
              setToken({ name: rotate.name, value: out.token });
              toast(t("svc.rotated"));
              setRotate(null);
            } catch {
              setRotate(null);
            }
          }}
        />
      ) : null}
      {status ? <SvcStatus {...status} onClose={() => setStatus(null)} /> : null}
      <OneTimeSecret open={!!token} title={t("svc.token.title")} body={t("svc.token.body")} label={t("svc.token.label", { name: token?.name ?? "" })} value={token?.value ?? ""} onDone={() => setToken(null)} />
    </div>
  );
}

function SvcStatus({ svc, to, onClose }: { svc: Svc; to: "active" | "suspended" | "revoked"; onClose: () => void }) {
  const toast = useToast();
  const [reason, setReason] = useState("");
  const m = useWrite<void, void>(() => api.post<void>(`/api/v1/services/${svc.id}/status`, { status: to, reason: reason.trim() }), ["/api/v1/services", "/api/v1/agents"], () => {
    toast(t("svc.status.done"));
    onClose();
  });
  return (
    <ConfirmDialog open onClose={onClose} onConfirm={() => reason.trim() && m.mutate()} title={t("svc.status.title", { name: svc.name })} body={t(`svc.status.body.${to}`)} confirmLabel={t(to === "active" ? "svc.reactivate" : to === "suspended" ? "svc.suspend" : "svc.revoke")} destructive={to !== "active"} loading={m.isPending} error={<InlineError error={m.error} />}>
      <Field label={t("svc.status.reason")}>{(p) => <Input {...p} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={200} />}</Field>
    </ConfirmDialog>
  );
}

function EnrolDialog({ onClose, onToken }: { onClose: () => void; onToken: (name: string, value: string) => void }) {
  const sites = useGet<Page<Schemas["Site"]>>("/api/v1/sites");
  const [name, setName] = useState("");
  const [kind, setKind] = useState<Schemas["CreateServiceRequest"]["kind"]>("gateway");
  const [site, setSite] = useState("");
  const [tried, setTried] = useState(false);
  const m = useWrite<void, Schemas["Created"]>(
    () => api.post<Schemas["Created"]>("/api/v1/services", { name: name.trim(), kind, site_id: site || undefined, attributes: {} }),
    ["/api/v1/services"],
    (out) => {
      onToken(out.name, out.token);
      onClose();
    },
  );
  return (
    <Dialog open onClose={onClose} title={t("svc.enrol")} footer={<><Button onClick={onClose}>{t("action.cancel")}</Button><Button variant="primary" loading={m.isPending} onClick={() => { setTried(true); if (name.trim()) m.mutate(); }}>{t("svc.form.create")}</Button></>}>
      <form className="grid gap-4" onSubmit={(e) => e.preventDefault()}>
        <Field label={t("svc.form.name")} error={tried && !name.trim() ? t("field.required") : undefined}>{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />}</Field>
        <Field label={t("svc.form.kind")}>
          {(p) => (
            <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
              {(["gateway", "worker", "integration", "endpoint"] as const).map((k) => <option key={k} value={k}>{t(`svc.kind.${k}`)}</option>)}
            </Select>
          )}
        </Field>
        <Field label={t("svc.form.site")} hint={t("svc.form.siteHint")} optional>
          {(p) => (
            <Select {...p} value={site} onChange={(e) => setSite(e.target.value)}>
              <option value="" />
              {(sites.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </Select>
          )}
        </Field>
        <InlineError error={m.error} />
      </form>
    </Dialog>
  );
}
