import { Plus, Trash2 } from "lucide-react";
import { Time } from "@/components/data";
import { Button, Field, Input, RadioOption, Select, Textarea } from "@/components/ui";
import { useSession } from "@/auth/session";
import { t } from "@/i18n";
import type { Schemas } from "@/lib/api";
import type { Draft, DraftProblems, SecretMode } from "./draft";
import { GrantList } from "./shared";

type Set = (fn: (d: Draft) => Draft) => void;

/** A setting that names something on the server, or signs in as the server, says so and who may choose it. */
export function hostHint(s: Schemas["ConnectorSetting"], value: string, help: string | undefined): string | undefined {
  const notes = [help];
  if (s.host) notes.push(t(`host.names.${s.host === "credential" || s.host === "folders" ? s.host : "file"}`));
  if (s.host_options?.includes(value)) notes.push(t("host.identity"));
  return notes.filter(Boolean).join(" ") || undefined;
}
const req = (p?: string, field?: string) => (p === "required" ? t("wizard.required", { field: field ?? "" }) : p === "reference" ? t("wizard.secret.refHint") : p === "zone" ? t("wizard.load.zoneInvalid") : undefined);

function validZone(z: string): boolean {
  try {
    new Intl.DateTimeFormat(undefined, { timeZone: z });
    return true;
  } catch {
    return false;
  }
}

export function ConnectionSection({
  desc,
  draft,
  set,
  problems,
  sites,
  secretStates,
  lockedKind,
}: {
  desc: Schemas["Descriptor"];
  draft: Draft;
  set: Set;
  problems: DraftProblems;
  sites: Schemas["Site"][];
  secretStates?: Schemas["SecretState"][];
  lockedKind?: boolean;
}) {
  const plain = desc.settings.filter((x) => !x.secret && x.group !== "changes");
  const secrets = desc.settings.filter((x) => x.secret && x.group !== "changes");
  const changeSettings = desc.settings.filter((x) => x.group === "changes");
  const renderSetting = (s: Schemas["ConnectorSetting"]) => {
    const err = req(problems[`setting:${s.key}`], s.title);
    return (
      <Field key={s.key} label={s.title} hint={hostHint(s, draft.settings[s.key] ?? "", s.help ?? (s.example ? `e.g. ${s.example}` : undefined))} error={err} optional={!s.required}>
        {(p) =>
          s.options?.length ? (
            <Select {...p} value={draft.settings[s.key] ?? ""} onChange={(e) => set((d) => ({ ...d, settings: { ...d.settings, [s.key]: e.target.value } }))}>
              {s.options.map((o) => (
                <option key={o} value={o}>
                  {s.host_options?.includes(o) ? t("host.option", { option: o }) : o}
                </option>
              ))}
            </Select>
          ) : (
            <Input {...p} value={draft.settings[s.key] ?? ""} placeholder={s.example} onChange={(e) => set((d) => ({ ...d, settings: { ...d.settings, [s.key]: e.target.value } }))} />
          )
        }
      </Field>
    );

  };
  const { can } = useSession();
  const renderSecret = (s: Schemas["ConnectorSetting"]) => {
    const sd = draft.secrets[s.key] ?? { mode: "value" as SecretMode, value: "" };
    const stored = secretStates?.find((x) => x.key === s.key);
    const setSd = (patch: Partial<typeof sd>) => set((d) => ({ ...d, secrets: { ...d.secrets, [s.key]: { ...sd, ...patch } } }));
    return (
      <div key={s.key} className="grid gap-2">
        <p className="text-data font-medium">{s.title}</p>
        {stored ? (
          <p className="text-caption text-muted-foreground">
            {stored.storage === "reference" ? t("wizard.secret.storedRef", { ref: stored.reference ?? "" }) : <>{t("wizard.secret.stored", { when: "" })}<Time value={stored.updated_at} /></>}
          </p>
        ) : null}
        <div className="flex flex-wrap gap-x-5 gap-y-1.5" role="radiogroup" aria-label={t("wizard.secret.how", { title: s.title })}>
          {(stored ? (["keep", "value", "ref", "remove"] as const) : (["value", "ref"] as const)).filter((m) => m !== "ref" || can("settings.manage") || sd.mode === "ref").map((m) => (
            <RadioOption
              key={m}
              className="border-0 p-0 has-[:checked]:bg-transparent"
              name={`secret-${s.key}`}
              checked={sd.mode === m}
              onChange={() => setSd({ mode: m })}
              title={m === "keep" ? t("wizard.secret.keep") : m === "value" ? (stored ? t("wizard.secret.replace") : t("wizard.secret.value")) : m === "ref" ? t("wizard.secret.ref") : t("wizard.secret.remove")}
            />
          ))}
        </div>
        {sd.mode === "keep" && problems[`secret:${s.key}`] === "binds" ? <p role="alert" className="text-data font-medium text-destructive">{t("wizard.secret.binds", { title: s.title.toLowerCase() })}</p> : null}
        {!can("settings.manage") ? <p className="text-caption text-muted-foreground">{t("wizard.secret.refNeeds")}</p> : (
          <p className="text-caption text-muted-foreground">{t("wizard.secret.refAllowed")}</p>
        )}
        {sd.mode === "value" || sd.mode === "ref" ? (
          <Field label={sd.mode === "ref" ? t("wizard.secret.ref") : s.title} hint={sd.mode === "ref" ? t("wizard.secret.refHint") : t("wizard.secret.valueHint")} error={req(problems[`secret:${s.key}`], s.title)}>
            {(p) => (
              <Input
                {...p}
                type={sd.mode === "value" ? "password" : "text"}
                autoComplete="off"
                spellCheck={false}
                value={sd.value}
                placeholder={sd.mode === "ref" ? "env:DATABASE_PASSWORD" : undefined}
                onChange={(e) => setSd({ value: e.target.value })}
              />
            )}
          </Field>
        ) : null}
      </div>
    );

  };
  return (
    <div className="grid gap-5">
      {!lockedKind ? (
        <details className="rounded-panel border border-border bg-muted/50 p-4" open>
          <summary className="cursor-pointer text-body font-semibold">{t("wizard.connect.grants")}</summary>
          <p className="mt-2 mb-3 text-data text-muted-foreground">{t("wizard.connect.grantsIntro")}</p>
          <GrantList permissions={desc.permissions} />
        </details>
      ) : null}
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("wizard.connect.name")} hint={t("wizard.connect.nameHint")} error={req(problems.name, t("wizard.connect.name"))} className="sm:col-span-2">
          {(p) => <Input {...p} value={draft.name} onChange={(e) => set((d) => ({ ...d, name: e.target.value }))} maxLength={200} />}
        </Field>
        <Field label={t("wizard.connect.description")} optional className="sm:col-span-2">
          {(p) => <Input {...p} value={draft.description} onChange={(e) => set((d) => ({ ...d, description: e.target.value }))} />}
        </Field>
        <Field label={t("wizard.connect.environment")}>
          {(p) => (
            <Select {...p} value={draft.environment} onChange={(e) => set((d) => ({ ...d, environment: e.target.value }))}>
              {["production", "staging", "development", "unknown"].map((x) => (
                <option key={x} value={x}>
                  {x}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("wizard.connect.site")} hint={t("wizard.connect.siteHint")}>
          {(p) => (
            <Select {...p} value={draft.site_id} onChange={(e) => set((d) => ({ ...d, site_id: e.target.value }))}>
              <option value="">{t("wizard.connect.siteNone")}</option>
              {sites.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
      </div>
      <div className="grid gap-4 sm:grid-cols-2">{plain.map(renderSetting)}</div>
      {secrets.length ? (
        <fieldset className="grid gap-4 rounded-panel border border-border p-4">
          <legend className="px-1 text-data font-semibold">{t("wizard.connect.secrets")}</legend>
          {secrets.map(renderSecret)}
        </fieldset>
      ) : null}
      {changeSettings.length ? (
        <fieldset className="grid gap-4 rounded-panel border border-border p-4">
          <legend className="px-1 text-data font-semibold">{t("ca.settings")}</legend>
          <p className="text-data text-muted-foreground">{t("ca.settings.intro")} {t("ca.intro")}</p>
          <div className="grid gap-4 sm:grid-cols-2">{changeSettings.filter((x) => !x.secret).map(renderSetting)}</div>
          {changeSettings.filter((x) => x.secret).map(renderSecret)}
        </fieldset>
      ) : null}
    </div>
  );
}

export function ScopeSection({ draft, set, desc }: { draft: Draft; set: Set; desc: Schemas["Descriptor"] }) {
  const canRead = desc.operations.some((o) => (o.name === "sample" || o.name === "full_read") && o.support !== "no");
  const modes = ["metadata", ...(canRead ? ["sample", "full"] : [])];
  return (
    <div className="grid gap-5">
      <fieldset className="grid gap-2">
        <legend className="text-data font-semibold">{t("wizard.scope.mode")}</legend>
        {modes.map((m) => (
          <RadioOption key={m} name="read_mode" checked={draft.read_mode === m} onChange={() => set((d) => ({ ...d, read_mode: m }))} title={t(`wizard.scope.mode.${m as "sample"}`)} help={t(`wizard.scope.mode.${m as "sample"}.help` as "wizard.scope.mode.sample.help")} />
        ))}
      </fieldset>
      <div className="grid gap-4 md:grid-cols-2">
        <Field label={t("wizard.scope.include")} hint={t("wizard.scope.includeHint")}>
          {(p) => <Textarea {...p} className="font-mono" rows={4} value={draft.include} onChange={(e) => set((d) => ({ ...d, include: e.target.value }))} spellCheck={false} />}
        </Field>
        <Field label={t("wizard.scope.exclude")} hint={t("wizard.scope.excludeHint")}>
          {(p) => <Textarea {...p} className="font-mono" rows={4} value={draft.exclude} onChange={(e) => set((d) => ({ ...d, exclude: e.target.value }))} spellCheck={false} />}
        </Field>
      </div>
    </div>
  );
}

// Weekday names come from the browser's own calendar, so they follow the viewer's language.
const days = [0, 1, 2, 3, 4, 5, 6].map((n) => [String(n), new Intl.DateTimeFormat(undefined, { weekday: "short", timeZone: "UTC" }).format(new Date(Date.UTC(2023, 0, 1 + n)))] as const);

export function LoadSection({ draft, set, problems }: { draft: Draft; set: Set; problems: DraftProblems }) {
  const b = draft.budget;
  const setB = (k: keyof Draft["budget"], v: string) => set((d) => ({ ...d, budget: { ...d.budget, [k]: v } }));
  return (
    <div className="grid gap-6">
      <fieldset className="grid gap-3">
        <legend className="text-data font-semibold">{t("wizard.load.budget")}</legend>
        <p className="text-data text-muted-foreground">{t("wizard.load.budgetIntro")}</p>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("wizard.load.concurrency")} optional>
            {(p) => <Input {...p} type="number" min={1} max={64} inputMode="numeric" value={b.max_concurrency} onChange={(e) => setB("max_concurrency", e.target.value)} />}
          </Field>
          <Field label={t("wizard.load.requests")} optional>
            {(p) => <Input {...p} type="number" min={0} step="any" value={b.requests_per_second} onChange={(e) => setB("requests_per_second", e.target.value)} />}
          </Field>
          <Field label={t("wizard.load.bytes")} optional>
            {(p) => <Input {...p} type="number" min={0} inputMode="numeric" value={b.bytes_per_second} onChange={(e) => setB("bytes_per_second", e.target.value)} />}
          </Field>
          <Field label={t("wizard.load.timeout")} optional>
            {(p) => <Input {...p} type="number" min={0} max={3600000} inputMode="numeric" value={b.statement_timeout_ms} onChange={(e) => setB("statement_timeout_ms", e.target.value)} />}
          </Field>
        </div>
      </fieldset>
      <Field label={t("wizard.load.schedule")}>
        {(p) => (
          <Select {...p} value={draft.schedule} onChange={(e) => set((d) => ({ ...d, schedule: e.target.value }))} className="max-w-sm">
            {["manual", "hourly", "daily", "weekly"].map((x) => (
              <option key={x} value={x}>
                {t(`wizard.load.schedule.${x as "manual"}`)}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <fieldset className="grid gap-3">
        <legend className="text-data font-semibold">{t("wizard.load.quiet")}</legend>
        <p className="text-data text-muted-foreground">{t("wizard.load.quietIntro")}</p>
        {draft.quiet.map((q, i) => (
          <div key={i} className="grid gap-3 rounded-panel border border-border p-3">
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label={t("wizard.load.quietStart")}>
                {(p) => <Input {...p} type="time" value={q.start} onChange={(e) => set((d) => ({ ...d, quiet: d.quiet.map((x, j) => (j === i ? { ...x, start: e.target.value } : x)) }))} />}
              </Field>
              <Field label={t("wizard.load.quietEnd")}>
                {(p) => <Input {...p} type="time" value={q.end} onChange={(e) => set((d) => ({ ...d, quiet: d.quiet.map((x, j) => (j === i ? { ...x, end: e.target.value } : x)) }))} />}
              </Field>
              <Field label={t("wizard.load.quietZone")} error={q.time_zone && !validZone(q.time_zone) ? t("wizard.load.zoneInvalid") : req(problems[`quiet:${i}`])}>
                {(p) => <Input {...p} value={q.time_zone} onChange={(e) => set((d) => ({ ...d, quiet: d.quiet.map((x, j) => (j === i ? { ...x, time_zone: e.target.value } : x)) }))} />}
              </Field>
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1" role="group" aria-label={t("wizard.load.quietDays")}>
              <span className="text-data text-muted-foreground">{q.days.length ? t("wizard.load.quietDays") : t("wizard.load.quietEveryDay")}</span>
              {days.map(([n, label]) => (
                <label key={n} className="flex items-center gap-1.5 text-data">
                  <input
                    type="checkbox"
                    checked={q.days.includes(Number(n))}
                    onChange={(e) => set((d) => ({ ...d, quiet: d.quiet.map((x, j) => (j === i ? { ...x, days: e.target.checked ? [...x.days, Number(n)].sort() : x.days.filter((y) => y !== Number(n)) } : x)) }))}
                  />
                  {label}
                </label>
              ))}
            </div>
            <div>
              <Button size="sm" variant="ghost" onClick={() => set((d) => ({ ...d, quiet: d.quiet.filter((_, j) => j !== i) }))}>
                <Trash2 className="size-4" aria-hidden />
                {t("wizard.load.removeQuiet")}
              </Button>
            </div>
          </div>
        ))}
        <div>
          <Button
            size="sm"
            onClick={() =>
              set((d) => ({ ...d, quiet: [...d.quiet, { days: [], start: "22:00", end: "06:00", time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC" }] }))
            }
          >
            <Plus className="size-4" aria-hidden />
            {t("wizard.load.addQuiet")}
          </Button>
        </div>
      </fieldset>
    </div>
  );
}
