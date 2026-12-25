import { useState } from "react";
import { Link } from "react-router-dom";
import { Plus } from "lucide-react";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, StatusBadge, Time, type Column } from "@/components/data";
import { Dialog } from "@/components/Dialog";
import { Denied, EmptyState, InlineError, NeedsRole } from "@/components/feedback";
import { OneTimeSecret } from "@/components/OneTimeSecret";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, Checkbox, Field, Input, Select, Textarea } from "@/components/ui";
import { ApiError, api, type Page, type Schemas } from "@/lib/api";
import { useGet, useList, useWrite } from "@/lib/query";
import { t } from "@/i18n";

type Agent = Schemas["Agent"];
const purposeRe = /^[a-z][a-z0-9_.-]{0,99}$/;

export function useOwnerChoices() {
  const { can, session } = useSession();
  const users = useGet<Page<Schemas["User"]>>(can("users.read") ? "/api/v1/users" : null, { limit: 200 });
  const me = session ? [{ id: session.user.id, name: `${session.user.name} (${t("grants.form.personSelf").toLowerCase()})` }] : [];
  const others = (users.data?.items ?? []).filter((u) => u.status === "active" && u.id !== session?.user.id).map((u) => ({ id: u.id, name: u.name }));
  return [...me, ...others];
}

export function Agents() {
  const { can } = useSession();
  const list = useList<Agent>(can("agents.read") ? "/api/v1/agents" : null);
  const [form, setForm] = useState<{ agent?: Agent } | null>(null);
  const [token, setToken] = useState<{ name: string; value: string } | null>(null);
  if (!can("agents.read")) return <Denied permission="agents.read" />;
  const cols: Column<Agent>[] = [
    {
      key: "name",
      header: t("agents.col.name"),
      sticky: true,
      cell: (a) => (
        <div className="min-w-40">
          <p className="font-medium">{a.name}</p>
          <p className="text-caption text-muted-foreground">{t(`agents.form.kind.${a.kind}`)}</p>
        </div>
      ),
    },
    { key: "purpose", header: t("agents.col.purpose"), cell: (a) => <span className="font-mono text-data">{a.purpose}</span> },
    { key: "owner", header: t("agents.col.owner"), hideBelow: "md", cell: (a) => a.owner_name ?? "" },
    { key: "routes", header: t("agents.col.routes"), hideBelow: "lg", cell: (a) => (a.routes.length ? <span className="flex flex-wrap gap-1">{a.routes.map((r) => <Badge key={r}>{r}</Badge>)}</span> : <span className="text-muted-foreground">{t("agents.noRoutes")}</span>) },
    { key: "seen", header: t("agents.col.seen"), hideBelow: "lg", cell: (a) => <Time value={a.last_seen_at} relativeToo /> },
    { key: "status", header: t("agents.col.status"), cell: (a) => <StatusBadge status={a.status} /> },
    {
      key: "act",
      header: <span className="sr-only">{t("action.edit")}</span>,
      cell: (a) => (
        <div className="flex gap-2">
          <Link to={`/gateway/grants?agent=${a.id}`} className="text-data text-primary underline underline-offset-2">{t("agents.grants")}</Link>
          {can("agents.manage") ? <Button size="sm" onClick={() => setForm({ agent: a })} aria-label={`${t("agents.edit")}: ${a.name}`}>{t("agents.edit")}</Button> : null}
        </div>
      ),
    },
  ];
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-body text-muted-foreground">{t("agents.intro")}</p>
        {can("agents.manage") ? (
          <Button variant="primary" onClick={() => setForm({})}>
            <Plus className="size-4" aria-hidden />
            {t("agents.register")}
          </Button>
        ) : (
          <NeedsRole permission="agents.manage" />
        )}
      </div>
      <Card>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(a) => a.id}
          caption={t("agents.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={<EmptyState title={t("agents.empty.title")} action={can("agents.manage") ? <Button variant="primary" onClick={() => setForm({})}>{t("agents.register")}</Button> : undefined}>{t("agents.empty.body")}</EmptyState>}
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
      {form ? <AgentForm agent={form.agent} onClose={() => setForm(null)} onToken={(name, value) => setToken({ name, value })} /> : null}
      <OneTimeSecret open={!!token} title={t("agents.token.title")} body={t("agents.token.body")} label={t("agents.token.label", { name: token?.name ?? "" })} value={token?.value ?? ""} onDone={() => setToken(null)} />
    </div>
  );
}

function AgentForm({ agent, onClose, onToken }: { agent?: Agent; onClose: () => void; onToken: (name: string, value: string) => void }) {
  const { can } = useSession();
  const toast = useToast();
  const owners = useOwnerChoices();
  const routes = useGet<Page<Schemas["GatewayRoute"]>>(can("policies.read") ? "/api/v1/gateway-routes" : null);
  const editing = !!agent;
  const [name, setName] = useState(agent?.name ?? "");
  const [kind, setKind] = useState<Schemas["AgentInput"]["kind"]>(agent?.kind ?? "agent");
  const [purpose, setPurpose] = useState(agent?.purpose ?? "");
  const [description, setDescription] = useState(agent?.description ?? "");
  const [owner, setOwner] = useState(agent?.owner_id ?? "");
  const [picked, setPicked] = useState<string[]>(agent?.routes ?? []);
  const [tried, setTried] = useState(false);
  const save = useWrite<void, Agent | (Agent & { token: string })>(
    () =>
      editing
        ? api.put<Agent>(`/api/v1/agents/${agent.id}`, { purpose: purpose.trim(), description: description.trim(), routes: picked })
        : api.post<Agent & { token: string }>("/api/v1/agents", { name: name.trim(), kind, purpose: purpose.trim(), description: description.trim(), owner_id: owner || owners[0]?.id, routes: picked }),
    ["/api/v1/agents"],
    (out) => {
      if ("token" in out) onToken(out.name, out.token);
      else toast(t("agents.updated"));
      onClose();
    },
  );
  const badPurpose = !purposeRe.test(purpose.trim());
  const routeNames = (routes.data?.items ?? []).map((r) => r.name);
  const err = save.error instanceof ApiError ? save.error : undefined;
  return (
    <Dialog
      open
      onClose={onClose}
      wide
      title={editing ? t("agents.edit.title", { name: agent.name }) : t("agents.register")}
      footer={
        <>
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          <Button
            variant="primary"
            loading={save.isPending}
            onClick={() => {
              setTried(true);
              if (!badPurpose && (editing || name.trim())) save.mutate();
            }}
          >
            {editing ? t("agents.edit.save") : t("agents.form.create")}
          </Button>
        </>
      }
    >
      <form className="grid gap-4" onSubmit={(e) => e.preventDefault()}>
        {editing ? <p className="text-data text-muted-foreground">{t("agents.edit.help")}</p> : null}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("agents.form.name")} error={tried && !editing && !name.trim() ? t("field.required") : undefined}>
            {(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} disabled={editing} maxLength={200} />}
          </Field>
          <Field label={t("agents.form.kind")}>
            {(p) => (
              <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as typeof kind)} disabled={editing}>
                <option value="agent">{t("agents.form.kind.agent")}</option>
                <option value="application">{t("agents.form.kind.application")}</option>
              </Select>
            )}
          </Field>
        </div>
        <Field label={t("agents.form.purpose")} hint={t("agents.form.purposeHint")} error={tried && badPurpose ? t("agents.form.purposeInvalid") : undefined}>
          {(p) => <Input {...p} className="ui-input font-mono" value={purpose} onChange={(e) => setPurpose(e.target.value)} maxLength={100} placeholder="order_support" />}
        </Field>
        <Field label={t("agents.form.description")} optional>
          {(p) => <Textarea {...p} rows={2} value={description} onChange={(e) => setDescription(e.target.value)} maxLength={1000} />}
        </Field>
        {!editing ? (
          <Field label={t("agents.form.owner")} hint={t("agents.form.ownerHint")}>
            {(p) => (
              <Select {...p} value={owner || owners[0]?.id || ""} onChange={(e) => setOwner(e.target.value)}>
                {owners.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        ) : null}
        <fieldset className="grid gap-2">
          <legend className="text-data font-medium">{t("agents.form.routes")}</legend>
          {routeNames.length === 0 ? <p className="text-data text-muted-foreground">{t("agents.form.routesNone")}</p> : null}
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {routeNames.map((r) => (
              <Checkbox key={r} label={r} checked={picked.includes(r)} onChange={(e) => setPicked(e.target.checked ? [...picked, r] : picked.filter((x) => x !== r))} />
            ))}
          </div>
        </fieldset>
        <InlineError error={err ?? save.error} />
      </form>
    </Dialog>
  );
}
