import { useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Route, Routes } from "react-router-dom";
import { useSession } from "@/auth/session";
import { DataTable, Time, type Column } from "@/components/data";
import { Banner, Denied, EmptyState, ErrorState, InlineError, NeedsRole, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { ConfirmDialog } from "@/components/Dialog";
import { PageHeader, Tabs } from "@/components/page";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input, Select } from "@/components/ui";
import { api, type Page, type Schemas } from "@/lib/api";
import { fromDraft, lessTime, toDraft, validZone, type CasePlan, type PlanDraft } from "@/lib/cases";
import { useGet } from "@/lib/query";
import { t, type MessageKey } from "@/i18n";
import { CasesTabs } from "./Cases";
import { PlanSteps } from "./PlanSteps";
import { severities } from "./parts";

export function CaseSettings() {
  const { can } = useSession();
  if (!can("cases.read")) return <Denied permission="cases.read" />;
  return (
    <div>
      <PageHeader title={t("csr.title")} intro={t("csr.intro")} />
      <CasesTabs />
      <Tabs
        label={t("csr.title")}
        items={[
          { to: "/cases/settings", label: t("csr.tab.plans"), end: true },
          { to: "/cases/settings/rules", label: t("csr.tab.rules") },
          { to: "/cases/settings/rooms", label: t("csr.tab.rooms") },
        ]}
      />
      {!can("cases.manage") ? <div className="mb-4"><NeedsRole permission="cases.manage" /></div> : null}
      <Routes>
        <Route index element={<Plans />} />
        <Route path="rules" element={<Rules />} />
        <Route path="rooms" element={<Rooms />} />
      </Routes>
    </div>
  );
}

type PlanVersion = Schemas["PlanVersion"];

function Plans() {
  const { can } = useSession();
  const q = useGet<Page<PlanVersion>>("/api/v1/case-plans");
  const users = useGet<Page<Schemas["User"]>>(can("users.read") ? "/api/v1/users" : null, { limit: 200 });
  const [editing, setEditing] = useState<(typeof severities)[number] | null>(null);
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const names = Object.fromEntries((users.data?.items ?? []).map((u) => [u.id, u.name]));
  const all = q.data.items;
  return (
    <div className="grid gap-5">
      <p className="max-w-3xl text-body text-muted-foreground">{t("csr.plans.intro")}</p>
      <ul aria-label={t("csr.plans.list")} className="grid gap-5">
        {severities.map((sev) => {
          const versions = all.filter((v) => v.severity === sev).sort((a, b) => a.version - b.version);
          const active = [...versions].reverse().find((v) => v.active) ?? versions[0];
          const pending = versions.filter((v) => !v.active && v.version > (active?.version ?? 0));
          return (
            <li key={sev}>
              <Card>
                <CardHeader
                  title={t("csr.plan.title", { severity: t(`severity.${sev}`).toLowerCase() })}
                  description={active ? [active.version ? t("csr.plans.version", { n: active.version }) : t("csr.plans.default"), active.created_by ? t("csr.plans.by", { name: active.created_by }) : ""].filter(Boolean).join(" · ") : undefined}
                  actions={can("cases.manage") && active ? <Button onClick={() => setEditing(sev)}>{t("csr.plans.edit")}</Button> : undefined}
                />
                <CardBody className="grid gap-4">
                  {active ? <PlanSteps plan={active.plan} names={names} /> : <p className="text-data text-muted-foreground">{t("csr.plans.empty")}</p>}
                  {pending.map((p) => (
                    <div key={p.version} className="grid gap-2 rounded-control border border-caution/50 bg-caution/5 p-3">
                      <p className="flex flex-wrap items-center gap-2 text-data font-medium">
                        <Badge tone="caution">{t("csr.plans.waiting")}</Badge>
                        {p.effective_at ? <>{t("csr.plans.startsAt", { when: "" })}<Time value={p.effective_at} /></> : null}
                      </p>
                      <PlanSteps plan={p.plan} names={names} />
                    </div>
                  ))}
                </CardBody>
              </Card>
              {editing === sev && active ? <PlanDialog severity={sev} current={active.plan} onClose={() => setEditing(null)} /> : null}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

const roles = ["owner", "deputy", "custodian", "responder", "managers"] as const;
const weekdays = [1, 2, 3, 4, 5, 6, 7];
const dayName = ["", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

function PlanDialog({ severity, current, onClose }: { severity: (typeof severities)[number]; current: CasePlan; onClose: () => void }) {
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const users = useGet<Page<Schemas["User"]>>(can("users.read") ? "/api/v1/users" : null, { limit: 200 });
  const [d, setD] = useState<PlanDraft>(() => toDraft(current));
  const [from, setFrom] = useState("");
  const result = fromDraft(d);
  const names = Object.fromEntries((users.data?.items ?? []).map((u) => [u.id, u.name]));
  const less = result.plan ? lessTime(result.plan, current) : [];
  const step = (i: number, patch: Partial<PlanDraft["steps"][number]>) => setD({ ...d, steps: d.steps.map((s, k) => (k === i ? { ...s, ...patch } : s)) });
  const toggleRole = (i: number, role: string, on: boolean) => step(i, { who: on ? [...d.steps[i].who, role] : d.steps[i].who.filter((w) => w !== role) });
  const effect = less.length ? t("csr.plan.effectLater", { what: less.join("; ") }) : t("csr.plan.effectNow");
  return (
    <FormDialog
      wide
      dismissable={false}
      title={t("csr.plan.title", { severity: t(`severity.${severity}`).toLowerCase() })}
      submitLabel={t("csr.plan.save")}
      onClose={onClose}
      disabled={!result.plan}
      onSubmit={async () => {
        const out = await api.put<Page<PlanVersion>>(`/api/v1/case-plans/${severity}`, { plan: result.plan, ...(from ? { from: new Date(`${from}T00:00:00`).toISOString() } : {}) });
        const mine = out.items.filter((v) => v.severity === severity).sort((a, b) => b.version - a.version)[0];
        await qc.invalidateQueries({ queryKey: ["/api/v1/case-plans"] });
        toast(t("csr.plan.saved", { effect: mine && !mine.active && mine.effective_at ? t("csr.plan.savedLater", { when: new Date(mine.effective_at).toLocaleString() }) : t("csr.plan.savedNow") }));
        onClose();
      }}
    >
      <fieldset className="grid gap-4">
        <legend className="mb-1 text-title font-semibold">{t("csr.plan.steps")}</legend>
        {d.steps.map((s, i) => (
          <div key={i} className="grid gap-3 rounded-control border border-border p-3">
            <div className="flex items-center justify-between gap-2">
              <p className="text-data font-semibold">{t("csr.plan.step", { n: i + 1 })}</p>
              {d.steps.length > 1 ? (
                <Button size="sm" variant="ghost" aria-label={t("csr.plan.removeStep", { n: i + 1 })} onClick={() => setD({ ...d, steps: d.steps.filter((_, k) => k !== i) })}>
                  <Trash2 className="size-4" aria-hidden />
                </Button>
              ) : null}
            </div>
            <fieldset>
              <legend className="text-data font-medium">{t("csr.plan.who")}</legend>
              <p className="mb-1 text-caption text-muted-foreground">{t("csr.plan.whoHint")}</p>
              <div className="flex flex-wrap gap-x-5 gap-y-1">
                {roles.map((r) => (
                  <Checkbox key={r} label={t(`cs.role.${r === "managers" ? "managers" : r}`)} checked={s.who.includes(r)} onChange={(e) => toggleRole(i, r, e.target.checked)} />
                ))}
              </div>
              {s.who.filter((w) => !(roles as readonly string[]).includes(w)).map((w) => (
                <Checkbox key={w} className="mt-1" label={names[w] ?? t("csr.plan.person")} checked onChange={() => step(i, { who: s.who.filter((x) => x !== w) })} />
              ))}
              {can("users.read") ? (
                <Field label={t("csr.plan.person")} className="mt-2 max-w-xs" optional>
                  {(p) => (
                    <Select {...p} value="" onChange={(e) => e.target.value && step(i, { who: [...s.who, e.target.value] })}>
                      <option value="" />
                      {(users.data?.items ?? []).filter((u) => u.status === "active" && !s.who.includes(u.id)).map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}
                    </Select>
                  )}
                </Field>
              ) : null}
            </fieldset>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label={t("csr.plan.minutes")}>{(p) => <Input {...p} type="number" min={1} max={43200} value={s.minutes} onChange={(e) => step(i, { minutes: e.target.value })} />}</Field>
              <Field label={t("csr.plan.channels")}>
                {(p) => (
                  <Select {...p} value={s.channels} onChange={(e) => step(i, { channels: e.target.value as typeof s.channels })}>
                    {(["all", "other", "inbox"] as const).map((c) => <option key={c} value={c}>{t(`cp.channels.${c}.short`)}</option>)}
                  </Select>
                )}
              </Field>
            </div>
          </div>
        ))}
        {d.steps.length < 10 ? (
          <div>
            <Button size="sm" onClick={() => setD({ ...d, steps: [...d.steps, { who: ["managers"], minutes: "60", channels: "all" }] })}>
              <Plus className="size-4" aria-hidden />
              {t("csr.plan.addStep")}
            </Button>
          </div>
        ) : null}
      </fieldset>
      <Field label={t("csr.plan.fix")} className="max-w-xs">{(p) => <Input {...p} type="number" min={1} max={8760} value={d.fix} onChange={(e) => setD({ ...d, fix: e.target.value })} />}</Field>
      <Checkbox label={t("csr.plan.calendar")} hint={t("csr.plan.calendarHelp")} checked={d.calendar} onChange={(e) => setD({ ...d, calendar: e.target.checked })} />
      {d.calendar ? (
        <div className="grid gap-3 rounded-control border border-border p-3">
          <Field label={t("csr.plan.zone")} hint={t("csr.plan.zoneHint")} error={validZone(d.zone) ? undefined : t("csr.plan.invalidZone")} className="max-w-sm">{(p) => <Input {...p} value={d.zone} onChange={(e) => setD({ ...d, zone: e.target.value })} />}</Field>
          <fieldset>
            <legend className="text-data font-medium">{t("csr.plan.days")}</legend>
            <div className="flex flex-wrap gap-x-5 gap-y-1">
              {weekdays.map((n) => (
                <Checkbox key={n} label={dayName[n]} checked={d.days.includes(n)} onChange={(e) => setD({ ...d, days: e.target.checked ? [...d.days, n] : d.days.filter((x) => x !== n) })} />
              ))}
            </div>
          </fieldset>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={t("csr.plan.from")}>{(p) => <Input {...p} type="time" value={d.from} onChange={(e) => setD({ ...d, from: e.target.value })} />}</Field>
            <Field label={t("csr.plan.to")}>{(p) => <Input {...p} type="time" value={d.to} onChange={(e) => setD({ ...d, to: e.target.value })} />}</Field>
          </div>
          <Field label={t("csr.plan.holidays")} hint={t("csr.plan.holidaysHint")} optional>{(p) => <Input {...p} value={d.holidays} onChange={(e) => setD({ ...d, holidays: e.target.value })} />}</Field>
        </div>
      ) : null}
      <Field label={t("csr.plan.startFrom")} hint={t("csr.plan.startFromHint")} optional className="max-w-xs">{(p) => <Input {...p} type="date" value={from} onChange={(e) => setFrom(e.target.value)} />}</Field>
      {result.errors.length ? (
        <Banner tone="caution">
          <ul className="list-disc pl-5">{result.errors.map((k) => <li key={k}>{t(k as MessageKey)}</li>)}</ul>
        </Banner>
      ) : null}
      {result.plan ? (
        <div className="grid gap-2 rounded-control bg-muted/50 p-3">
          <h3 className="text-data font-semibold">{t("csr.plan.means")}</h3>
          <PlanSteps plan={result.plan} names={names} />
          <h3 className="mt-1 text-data font-semibold">{t("csr.plan.effect")}</h3>
          <p className="text-data">{effect}</p>
        </div>
      ) : null}
    </FormDialog>
  );
}

function Rules() {
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const q = useGet<Page<Schemas["CaseRule"]>>("/api/v1/case-rules");
  const [off, setOff] = useState<Schemas["CaseRule"] | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  if (q.isPending) return <PageSkeleton />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const save = async (r: Schemas["CaseRule"], enabled: boolean, severity: string) => {
    setBusy(true);
    setErr(null);
    try {
      await api.put(`/api/v1/case-rules/${r.id}`, { enabled, severity });
      await qc.invalidateQueries({ queryKey: ["/api/v1/case-rules"] });
      toast(t("csr.rules.saved"));
      setOff(null);
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const manage = can("cases.manage");
  const cols: Column<Schemas["CaseRule"]>[] = [
    {
      key: "rule",
      header: t("csr.rules.col.rule"),
      sticky: true,
      cell: (r) => (
        <div className="min-w-44 max-w-sm">
          <p className="font-medium">{r.title}</p>
          <p className="text-caption text-muted-foreground">{t("csr.rules.col.opens")}: {r.what}</p>
          <p className="text-caption text-muted-foreground">{t("csr.rules.col.closes")}: {r.closes}</p>
          {r.severity_note ? <p className="text-caption text-muted-foreground">{t("csr.rules.col.severity")}: {r.severity_note}</p> : null}
        </div>
      ),
    },
    {
      key: "sev",
      header: t("csr.rules.col.severity"),
      cell: (r) =>
        manage ? (
          <Select className="min-w-44" aria-label={t("csr.rules.severity", { name: r.title })} value={r.severity_fixed ? r.severity : ""} onChange={(e) => void save(r, r.enabled, e.target.value)} disabled={busy}>
            <option value="">{r.severity_fixed ? t("csr.rules.fixed") : `${t(`severity.${r.severity as "high"}`)} (${t("csr.rules.usual")})`}</option>
            {severities.map((s) => <option key={s} value={s}>{t(`severity.${s}`)}</option>)}
          </Select>
        ) : (
          <Badge>{t(`severity.${r.severity as "high"}`)}</Badge>
        ),
    },
    {
      key: "on",
      header: t("csr.rules.col.on"),
      cell: (r) => <Checkbox aria-label={t("csr.rules.toggle", { name: r.title })} label={r.enabled ? t("csr.rules.on") : t("status.paused")} checked={r.enabled} disabled={!manage || busy} onChange={(e) => (e.target.checked ? void save(r, true, r.severity_fixed ? r.severity : "") : setOff(r))} />,
    },
  ];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("csr.rules.intro")}</p>
      {!off ? <InlineError error={err} /> : null}
      <Card>
        <DataTable rows={q.data.items} columns={cols} rowKey={(r) => r.id} caption={t("csr.rules.table")} />
      </Card>
      <ConfirmDialog open={!!off} onClose={() => { setOff(null); setErr(null); }} onConfirm={() => off && void save(off, false, off.severity_fixed ? off.severity : "")} title={t("csr.rules.offConfirm")} body={<><p>{off?.title}</p><p>{t("csr.rules.offBody")}</p></>} confirmLabel={t("csr.rules.off")} destructive loading={busy} error={err ? <InlineError error={err} /> : undefined} />
    </div>
  );
}

function Rooms() {
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const rooms = useGet<Page<Schemas["CaseRoom"]>>("/api/v1/case-rooms");
  const channels = useGet<Schemas["NotifyChannel"][]>(can("settings.manage") ? "/api/v1/notify/channels" : null);
  const [err, setErr] = useState<unknown>(null);
  if (rooms.isPending) return <PageSkeleton />;
  if (rooms.error) return <ErrorState error={rooms.error} onRetry={() => rooms.refetch()} />;
  const set = async (id: string, min: string) => {
    setErr(null);
    try {
      await api.put(`/api/v1/case-rooms/${id}`, { min_severity: min });
      await qc.invalidateQueries({ queryKey: ["/api/v1/case-rooms"] });
      toast(t("csr.rooms.saved"));
    } catch (e) {
      setErr(e);
    }
  };
  const shared = (channels.data ?? []).filter((c) => c.scope === "shared");
  const known = new Map(rooms.data.items.map((r) => [r.channel_id, r]));
  const rows = shared.length ? shared.map((c) => ({ id: c.id, name: c.name, min: known.get(c.id)?.min_severity ?? "" })) : rooms.data.items.map((r) => ({ id: r.channel_id, name: r.name, min: r.min_severity }));
  const cols: Column<(typeof rows)[number]>[] = [
    { key: "name", header: t("csr.rooms.col.channel"), sticky: true, cell: (r) => r.name },
    {
      key: "min",
      header: t("csr.rooms.col.from"),
      cell: (r) => (
        <Select aria-label={t("csr.rooms.setting", { name: r.name })} value={r.min} disabled={!can("cases.manage")} onChange={(e) => void set(r.id, e.target.value)}>
          <option value="">{t("csr.rooms.never")}</option>
          {severities.map((s) => <option key={s} value={s}>{t(`severity.${s}`)}</option>)}
        </Select>
      ),
    },
  ];
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-body text-muted-foreground">{t("csr.rooms.intro")}</p>
      <Banner tone="info">{t("csr.rooms.pager")}</Banner>
      {!can("settings.manage") ? <NeedsRole permission="settings.manage" /> : null}
      <InlineError error={err} />
      <Card>
        <DataTable rows={rows} columns={cols} rowKey={(r) => r.id} caption={t("csr.rooms.table")} empty={<EmptyState title={t("csr.rooms.empty")}>{t("csr.rooms.emptyBody")}</EmptyState>} />
      </Card>
    </div>
  );
}
