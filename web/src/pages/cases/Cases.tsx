import { Plus } from "lucide-react";
import { useState } from "react";
import { Link, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, LoadMore, type Column } from "@/components/data";
import { useUrlFilters } from "@/components/filters";
import { EmptyState, NeedsRole } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { PageHeader, Tabs } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, Checkbox, Field, Input, Select, Textarea } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { type Case } from "@/lib/cases";
import { useGet, useList } from "@/lib/query";
import { t } from "@/i18n";
import { CaseDetail } from "./CaseDetail";
import { CaseSettings } from "./CaseSettings";
import { CaseStateBadge, Deadline, SeverityBadge, caseKinds, caseStates, roleWord, severities } from "./parts";

export function Cases() {
  return (
    <Routes>
      <Route index element={<CaseList />} />
      <Route path="settings/*" element={<CaseSettings />} />
      <Route path="plans" element={<Navigate to="/cases/settings" replace />} />
      <Route path=":id" element={<CaseDetail />} />
    </Routes>
  );
}

export function CasesTabs() {
  const { can } = useSession();
  return (
    <Tabs
      label={t("cs.nav")}
      items={[
        { to: "/cases", label: t("cs.tab.list"), end: true },
        { to: "/cases/settings", label: t("cs.tab.settings"), hidden: !can("cases.read") },
      ]}
    />
  );
}

const filterKeys = ["mine", "state", "severity", "kind", "source", "overdue", "nobody"] as const;

function CaseList() {
  const { can } = useSession();
  const f = useUrlFilters(filterKeys);
  const [opening, setOpening] = useState(false);
  const state = f.values.state || "unfinished";
  const query = {
    state: state === "any" ? "" : state,
    severity: f.values.severity,
    kind: f.values.kind,
    source: f.values.source,
    mine: f.values.mine === "true",
    overdue: f.values.overdue === "true",
    nobody: f.values.nobody === "true",
  };
  const list = useList<Case>("/api/v1/cases", query, { refetchInterval: 15_000 });
  const sources = useGet<Page<Schemas["Source"]>>(can("sources.read") ? "/api/v1/sources" : null, { limit: 200 });
  const filtered = f.active || state !== "unfinished";
  const cols: Column<Case>[] = [
    {
      key: "case",
      header: t("cs.col.case"),
      sticky: true,
      cell: (c) => (
        <div className="min-w-48 max-w-md">
          <Link to={`/cases/${c.id}`} className="font-medium text-primary underline-offset-2 hover:underline">
            {c.name} {c.title}
          </Link>
          <p className="mt-0.5 flex flex-wrap gap-1.5 text-caption text-muted-foreground">
            <span className="sm:hidden"><SeverityBadge severity={c.severity} /></span>
            <span>{t(`cs.kind.${c.kind}`)}</span>
            {c.mine ? <Badge tone="info">{t("cs.filter.mine")}</Badge> : null}
            {c.overdue ? <Badge tone="bad">{t("cs.overdue")}</Badge> : null}
          </p>
        </div>
      ),
    },
    { key: "severity", header: t("cs.col.severity"), hideBelow: "sm", cell: (c) => <SeverityBadge severity={c.severity} /> },
    { key: "state", header: t("cs.col.state"), cell: (c) => <CaseStateBadge state={c.state} /> },
    {
      key: "asked",
      header: t("cs.col.asked"),
      hideBelow: "md",
      cell: (c) => (c.assignee_name ? t("cs.now.who", { name: c.assignee_name, role: roleWord(c.asked_as || "assigned") }) : <span className="text-muted-foreground">{t("cs.nobody")}</span>),
    },
    { key: "deadline", header: t("cs.col.deadline"), hideBelow: "sm", cell: (c) => <Deadline value={c.state === "open" || c.state === "taken" || c.state === "fixed" ? c.fix_by : undefined} /> },
    { key: "source", header: t("cs.col.source"), hideBelow: "lg", cell: (c) => c.source_name ?? "" },
  ];
  return (
    <div>
      <PageHeader
        title={t("cs.title")}
        intro={t("cs.intro")}
        actions={
          can("cases.work") ? (
            <Button variant="primary" onClick={() => setOpening(true)}>
              <Plus className="size-4" aria-hidden />
              {t("cs.open")}
            </Button>
          ) : undefined
        }
      />
      <CasesTabs />
      <Card>
        <form role="search" className="grid gap-3 border-b border-border p-4 sm:grid-cols-2 lg:grid-cols-4" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("cs.filter.state")}>
            {(p) => (
              <Select {...p} value={state} onChange={(e) => f.set({ state: e.target.value === "unfinished" ? "" : e.target.value })}>
                <option value="unfinished">{t("cs.filter.unfinished")}</option>
                <option value="any">{t("filter.any")}</option>
                {caseStates.map((s) => (
                  <option key={s} value={s}>
                    {t(`cs.state.${s}`)}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t("cs.filter.severity")}>
            {(p) => (
              <Select {...p} value={f.values.severity} onChange={(e) => f.set({ severity: e.target.value })}>
                <option value="">{t("filter.any")}</option>
                {severities.map((s) => (
                  <option key={s} value={s}>
                    {t(`severity.${s}`)}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t("cs.filter.kind")}>
            {(p) => (
              <Select {...p} value={f.values.kind} onChange={(e) => f.set({ kind: e.target.value })}>
                <option value="">{t("filter.any")}</option>
                {caseKinds.map((s) => (
                  <option key={s} value={s}>
                    {t(`cs.kind.${s}`)}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          {can("sources.read") ? (
            <Field label={t("cs.filter.source")}>
              {(p) => (
                <Select {...p} value={f.values.source} onChange={(e) => f.set({ source: e.target.value })}>
                  <option value="">{t("filter.any")}</option>
                  {(sources.data?.items ?? []).map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          ) : null}
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 sm:col-span-2 lg:col-span-4">
            <Checkbox label={t("cs.filter.mine")} hint={t("cs.filter.mineHelp")} checked={f.values.mine === "true"} onChange={(e) => f.set({ mine: e.target.checked ? "true" : "" })} />
            <Checkbox label={t("cs.filter.overdue")} checked={f.values.overdue === "true"} onChange={(e) => f.set({ overdue: e.target.checked ? "true" : "" })} />
            <Checkbox label={t("cs.filter.nobody")} checked={f.values.nobody === "true"} onChange={(e) => f.set({ nobody: e.target.checked ? "true" : "" })} />
            {filtered ? (
              <Button size="sm" variant="ghost" onClick={() => f.clear()}>
                {t("action.clearFilters")}
              </Button>
            ) : null}
          </div>
        </form>
        <DataTable
          rows={list.items}
          columns={cols}
          rowKey={(c) => c.id}
          caption={t("cs.table")}
          loading={list.isPending}
          error={list.error}
          onRetry={() => list.refetch()}
          empty={filtered ? <EmptyState title={t("cs.empty")}>{t("cs.emptyBody")}</EmptyState> : <EmptyState title={t("cs.emptyFirst")}>{t("cs.emptyFirstBody")}</EmptyState>}
          footer={list.items.length ? <LoadMore count={list.items.length} hasNext={list.hasNextPage} loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
        />
      </Card>
      {!can("cases.work") ? <div className="mt-3"><NeedsRole permission="cases.work" /></div> : null}
      {opening ? <OpenCaseDialog onClose={() => setOpening(false)} /> : null}
    </div>
  );
}

function OpenCaseDialog({ onClose }: { onClose: () => void }) {
  const nav = useNavigate();
  const toast = useToast();
  const { can } = useSession();
  const sources = useGet<Page<Schemas["Source"]>>(can("sources.read") ? "/api/v1/sources" : null, { limit: 200 });
  const users = useGet<Page<Schemas["User"]>>(can("users.read") ? "/api/v1/users" : null, { limit: 200 });
  const [title, setTitle] = useState("");
  const [summary, setSummary] = useState("");
  const [kind, setKind] = useState<"exposure" | "incident" | "other">("other");
  const [severity, setSeverity] = useState<(typeof severities)[number]>("medium");
  const [source, setSource] = useState("");
  const [assignee, setAssignee] = useState("");
  return (
    <FormDialog
      wide
      title={t("cs.open")}
      submitLabel={t("cs.open.submit")}
      onClose={onClose}
      disabled={title.trim().length < 3 || !source}
      onSubmit={async () => {
        const out = await api.post<Case>("/api/v1/cases", { title: title.trim(), summary: summary.trim(), kind, severity, source_id: source, assignee_id: assignee });
        toast(t("cs.open.done"));
        nav(`/cases/${out.id}`);
      }}
    >
      <p className="text-body text-muted-foreground">{t("cs.open.intro")}</p>
      <Field label={t("cs.open.name")}>{(p) => <Input {...p} value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} />}</Field>
      <Field label={t("cs.open.summary")} optional>{(p) => <Textarea {...p} rows={3} value={summary} onChange={(e) => setSummary(e.target.value)} maxLength={2000} />}</Field>
      <div className="grid gap-4 sm:grid-cols-3">
        <Field label={t("cs.open.kind")}>
          {(p) => (
            <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
              {(["exposure", "incident", "other"] as const).map((k) => <option key={k} value={k}>{t(`cs.kind.${k}`)}</option>)}
            </Select>
          )}
        </Field>
        <Field label={t("cs.open.severity")}>
          {(p) => (
            <Select {...p} value={severity} onChange={(e) => setSeverity(e.target.value as typeof severity)}>
              {severities.map((k) => <option key={k} value={k}>{t(`severity.${k}`)}</option>)}
            </Select>
          )}
        </Field>
        <Field label={t("cs.open.source")}>
          {(p) => (
            <Select {...p} value={source} onChange={(e) => setSource(e.target.value)}>
              <option value="" />
              {(sources.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </Select>
          )}
        </Field>
      </div>
      <Field label={t("cs.open.assignee")} optional hint={assignee ? undefined : t("cs.noAssignee")}>
        {(p) => (
          <Select {...p} value={assignee} onChange={(e) => setAssignee(e.target.value)} disabled={!can("users.read")}>
            <option value="" />
            {(users.data?.items ?? []).map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}
          </Select>
        )}
      </Field>
      {!can("users.read") ? <NeedsRole permission="users.read" /> : null}
    </FormDialog>
  );
}
