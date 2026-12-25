import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Plus } from "lucide-react";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, StatusBadge, Time, type Column } from "@/components/data";
import { ConfirmDialog, Dialog } from "@/components/Dialog";
import { Banner, Denied, EmptyState, InlineError, NeedsRole } from "@/components/feedback";
import { OneTimeSecret } from "@/components/OneTimeSecret";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, Checkbox, Field, Input, Select, Textarea } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { useGet, useList, useWrite } from "@/lib/query";
import { t } from "@/i18n";
import { useOwnerChoices } from "./Agents";

type Grant = Schemas["Grant"];

export function Grants() {
  const { can } = useSession();
  const [params, setParams] = useSearchParams();
  const agent = params.get("agent") ?? "";
  const list = useList<Grant>(can("agents.read") ? "/api/v1/grants" : null, { agent });
  const agents = useGet<Page<Schemas["Agent"]>>(can("agents.read") ? "/api/v1/agents" : null);
  const [issuing, setIssuing] = useState(false);
  const [revoking, setRevoking] = useState<Grant | null>(null);
  const [token, setToken] = useState<string | null>(null);
  if (!can("agents.read")) return <Denied permission="agents.read" />;
  const cols: Column<Grant>[] = [
    { key: "agent", header: t("grants.col.agent"), sticky: true, cell: (g) => <span className="font-medium">{g.agent_name}</span> },
    { key: "person", header: t("grants.col.person"), hideBelow: "sm", cell: (g) => g.person_name },
    {
      key: "res",
      header: t("grants.col.resource"),
      cell: (g) => (
        <div>
          <p>
            {g.resource_type} <span className="font-mono text-data">{g.resource_id}</span>
          </p>
          {g.case_ref ? <p className="text-caption text-muted-foreground">{g.case_ref}</p> : null}
        </div>
      ),
    },
    { key: "actions", header: t("grants.col.actions"), hideBelow: "lg", cell: (g) => <span className="flex flex-wrap gap-1">{g.actions.map((a) => <Badge key={a}>{a}</Badge>)}</span> },
    { key: "exp", header: t("grants.col.expires"), hideBelow: "md", cell: (g) => <Time value={g.revoked_at ?? g.expires_at} /> },
    {
      key: "status",
      header: t("grants.col.status"),
      cell: (g) => (
        <div>
          <StatusBadge status={g.status} />
          {g.revoke_reason ? <p className="mt-1 max-w-48 text-caption text-muted-foreground">{t("grants.revokedWhy", { reason: g.revoke_reason })}</p> : null}
        </div>
      ),
    },
    {
      key: "act",
      header: <span className="sr-only">{t("grants.revoke")}</span>,
      cell: (g) => (can("grants.issue") && g.status === "active" ? <Button size="sm" variant="destructive-outline" onClick={() => setRevoking(g)} aria-label={`${t("grants.revoke")}: ${g.agent_name} ${g.resource_id}`}>{t("grants.revoke")}</Button> : null),
    },
  ];
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-body text-muted-foreground">{t("grants.intro")}</p>
        {can("grants.issue") ? (
          <Button variant="primary" onClick={() => setIssuing(true)}>
            <Plus className="size-4" aria-hidden />
            {t("grants.issue")}
          </Button>
        ) : (
          <NeedsRole permission="grants.issue" />
        )}
      </div>
      <Card>
        <form role="search" className="border-b border-border p-4" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("grants.filter.agent")} className="max-w-sm">
            {(p) => (
              <Select {...p} value={agent} onChange={(e) => setParams(e.target.value ? { agent: e.target.value } : {}, { replace: true })}>
                <option value="">{t("filter.all")}</option>
                {(agents.data?.items ?? []).map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        </form>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(g) => g.id}
          caption={t("grants.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={<EmptyState title={t("grants.empty.title")}>{t("grants.empty.body")}</EmptyState>}
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
      {issuing ? <IssueDialog onClose={() => setIssuing(false)} onToken={setToken} initialAgent={agent} /> : null}
      <RevokeDialog grant={revoking} onClose={() => setRevoking(null)} />
      <OneTimeSecret open={!!token} title={t("grants.token.title")} body={t("grants.token.body")} label={t("grants.token.label")} value={token ?? ""} onDone={() => setToken(null)} />
    </div>
  );
}

function IssueDialog({ onClose, onToken, initialAgent }: { onClose: () => void; onToken: (t: string) => void; initialAgent: string }) {
  const { can } = useSession();
  const toast = useToast();
  const agents = useGet<Page<Schemas["Agent"]>>("/api/v1/agents");
  const dests = useGet<Page<Schemas["Destination"]>>("/api/v1/destinations");
  const facts = useGet<Page<Schemas["PolicyFact"]>>("/api/v1/policy-facts");
  const people = useOwnerChoices();
  const active = (agents.data?.items ?? []).filter((a) => a.status === "active");
  const [agentId, setAgentId] = useState(initialAgent);
  const [person, setPerson] = useState("");
  const [resourceType, setResourceType] = useState("");
  const [resourceId, setResourceId] = useState("");
  const [caseRef, setCaseRef] = useState("");
  const [actions, setActions] = useState<string[]>(["tool.call", "model.submit"]);
  const [destinations, setDestinations] = useState<string[]>([]);
  const [minutes, setMinutes] = useState("60");
  const [tried, setTried] = useState(false);
  const agent = active.find((a) => a.id === (agentId || active[0]?.id));
  const actionList = facts.data?.items.find((f) => f.name === "action")?.values ?? ["tool.call", "tool.result", "model.submit", "model.response", "data.query"];
  const issue = useWrite<void, Schemas["GrantIssued"]>(
    () =>
      api.post<Schemas["GrantIssued"]>("/api/v1/grants", {
        agent_id: agent?.id,
        on_behalf_of: person || undefined,
        purpose: agent?.purpose,
        resource_type: resourceType.trim(),
        resource_id: resourceId.trim(),
        case_ref: caseRef.trim(),
        actions,
        destinations,
        minutes: Number(minutes),
      }),
    ["/api/v1/grants"],
    (out) => {
      toast(t("grants.issued"));
      onToken(out.token);
      onClose();
    },
  );
  const bad = !agent || !resourceType.trim() || !resourceId.trim() || !actions.length || !destinations.length || !(Number(minutes) >= 1 && Number(minutes) <= 1440);
  return (
    <Dialog
      open
      onClose={onClose}
      wide
      title={t("grants.issue")}
      footer={
        <>
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          <Button
            variant="primary"
            loading={issue.isPending}
            onClick={() => {
              setTried(true);
              if (!bad) issue.mutate();
            }}
          >
            {t("grants.form.submit")}
          </Button>
        </>
      }
    >
      <form className="grid gap-4" onSubmit={(e) => e.preventDefault()}>
        {active.length === 0 && !agents.isPending ? <Banner tone="caution">{t("grants.form.noAgents")}</Banner> : null}
        <Field label={t("grants.form.agent")}>
          {(p) => (
            <Select {...p} value={agent?.id ?? ""} onChange={(e) => setAgentId(e.target.value)}>
              {active.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <p className="text-data text-muted-foreground">
          {t("grants.form.purpose")}: <span className="font-mono">{agent?.purpose}</span>. {t("grants.form.purposeHint")}
        </p>
        {can("agents.manage") && people.length > 1 ? (
          <Field label={t("grants.form.person")} hint={t("grants.form.personHint")}>
            {(p) => (
              <Select {...p} value={person} onChange={(e) => setPerson(e.target.value)}>
                <option value="">{t("grants.form.personSelf")}</option>
                {people.slice(1).map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        ) : null}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("grants.form.resourceType")} hint={t("grants.form.resourceTypeHint")} error={tried && !resourceType.trim() ? t("field.required") : undefined}>
            {(p) => <Input {...p} value={resourceType} onChange={(e) => setResourceType(e.target.value)} maxLength={60} />}
          </Field>
          <Field label={t("grants.form.resourceId")} hint={t("grants.form.resourceIdHint")} error={tried && !resourceId.trim() ? t("field.required") : undefined}>
            {(p) => <Input {...p} value={resourceId} onChange={(e) => setResourceId(e.target.value)} maxLength={200} />}
          </Field>
        </div>
        <Field label={t("grants.form.case")} hint={t("grants.form.caseHint")} optional>
          {(p) => <Textarea {...p} rows={1} value={caseRef} onChange={(e) => setCaseRef(e.target.value)} maxLength={100} />}
        </Field>
        <fieldset className="grid gap-2">
          <legend className="text-data font-medium">{t("grants.form.actions")}</legend>
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {actionList.map((a) => (
              <Checkbox key={a} label={a} checked={actions.includes(a)} onChange={(e) => setActions(e.target.checked ? [...actions, a] : actions.filter((x) => x !== a))} />
            ))}
          </div>
        </fieldset>
        <fieldset className="grid gap-2">
          <legend className="text-data font-medium">{t("grants.form.destinations")}</legend>
          {dests.data && dests.data.items.length === 0 ? <p className="text-data text-muted-foreground">{t("grants.form.destinationsNone")}</p> : null}
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {(dests.data?.items ?? []).map((d) => (
              <Checkbox key={d.id} label={d.name} checked={destinations.includes(d.id)} onChange={(e) => setDestinations(e.target.checked ? [...destinations, d.id] : destinations.filter((x) => x !== d.id))} />
            ))}
          </div>
          {tried && !destinations.length ? <p className="text-caption font-medium text-destructive">{t("field.required")}</p> : null}
        </fieldset>
        <Field label={t("grants.form.minutes")} hint={t("grants.form.minutesHint")} className="max-w-xs">
          {(p) => <Input {...p} type="number" min={1} max={1440} value={minutes} onChange={(e) => setMinutes(e.target.value)} />}
        </Field>
        <InlineError error={issue.error} />
      </form>
    </Dialog>
  );
}

function RevokeDialog({ grant, onClose }: { grant: Grant | null; onClose: () => void }) {
  const toast = useToast();
  const [reason, setReason] = useState("");
  const m = useWrite<void, Grant>(() => api.post<Grant>(`/api/v1/grants/${grant?.id}/revoke`, { reason: reason.trim() }), ["/api/v1/grants"], () => {
    toast(t("grants.revoked"));
    setReason("");
    onClose();
  });
  if (!grant) return null;
  return (
    <ConfirmDialog open onClose={onClose} onConfirm={() => reason.trim().length >= 3 && m.mutate()} title={t("grants.revoke.title")} body={t("grants.revoke.body")} confirmLabel={t("grants.revoke")} destructive loading={m.isPending} error={<InlineError error={m.error} />}>
      <Field label={t("grants.revoke.reason")} hint={t("grants.revoke.reasonHint")}>
        {(p) => <Input {...p} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={200} />}
      </Field>
    </ConfirmDialog>
  );
}
