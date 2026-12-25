import type { Schemas } from "@/lib/api";

export type SecretMode = "value" | "ref" | "keep" | "remove";
export interface SecretDraft {
  mode: SecretMode;
  value: string;
}
export interface QuietDraft {
  days: number[];
  start: string;
  end: string;
  time_zone: string;
}
export interface Draft {
  kind: string;
  name: string;
  description: string;
  environment: string;
  site_id: string;
  settings: Record<string, string>;
  secrets: Record<string, SecretDraft>;
  include: string;
  exclude: string;
  read_mode: string;
  schedule: string;
  quiet: QuietDraft[];
  budget: { max_concurrency: string; requests_per_second: string; bytes_per_second: string; statement_timeout_ms: string };
  version: number;
  /** The settings as they were stored, to tell when an address that a credential belongs to has changed. */
  stored?: Record<string, string>;
}

export function emptyDraft(d?: Schemas["Descriptor"]): Draft {
  const settings: Record<string, string> = {};
  const secrets: Record<string, SecretDraft> = {};
  for (const s of d?.settings ?? []) {
    if (s.secret) secrets[s.key] = { mode: "value", value: "" };
    else settings[s.key] = s.default ?? "";
  }
  return {
    kind: d?.kind ?? "",
    name: "",
    description: "",
    environment: "production",
    site_id: "",
    settings,
    secrets,
    include: "",
    exclude: "",
    read_mode: "sample",
    schedule: "daily",
    quiet: [],
    budget: { max_concurrency: "", requests_per_second: "", bytes_per_second: "", statement_timeout_ms: "" },
    version: 0,
  };
}

export function fromSource(s: Schemas["Source"], d?: Schemas["Descriptor"]): Draft {
  const base = emptyDraft(d);
  const secrets = { ...base.secrets };
  for (const st of s.secrets) secrets[st.key] = { mode: "keep", value: "" };
  return {
    ...base,
    kind: s.kind,
    name: s.name,
    description: s.description,
    environment: s.environment,
    site_id: s.site_id ?? "",
    settings: { ...base.settings, ...s.settings },
    stored: { ...base.settings, ...s.settings },
    secrets,
    include: (s.scope.include ?? []).join("\n"),
    exclude: (s.scope.exclude ?? []).join("\n"),
    read_mode: s.read_mode,
    schedule: s.schedule,
    quiet: s.quiet_hours.map((q) => ({ days: q.days ?? [], start: q.start, end: q.end, time_zone: q.time_zone })),
    budget: {
      max_concurrency: s.budget.max_concurrency ? String(s.budget.max_concurrency) : "",
      requests_per_second: s.budget.requests_per_second ? String(s.budget.requests_per_second) : "",
      bytes_per_second: s.budget.bytes_per_second ? String(s.budget.bytes_per_second) : "",
      statement_timeout_ms: s.budget.statement_timeout_ms ? String(s.budget.statement_timeout_ms) : "",
    },
    version: s.version,
  };
}

const lines = (s: string) => s.split("\n").map((x) => x.trim()).filter(Boolean);
const num = (s: string) => (s.trim() === "" ? undefined : Number(s));

/** What the server wants. It marks quiet_hours, site_id and version as required even when empty. */
export function toInput(d: Draft): Schemas["SourceInput"] {
  const secrets: Record<string, string> = {};
  for (const [k, v] of Object.entries(d.secrets)) {
    if (v.mode === "value" || v.mode === "ref") {
      if (v.value.trim() !== "") secrets[k] = v.value.trim();
    } else if (v.mode === "remove") secrets[k] = "";
  }
  const settings: Record<string, string> = {};
  for (const [k, v] of Object.entries(d.settings)) if (v.trim() !== "") settings[k] = v.trim();
  return {
    kind: d.kind,
    name: d.name.trim(),
    description: d.description.trim(),
    environment: d.environment,
    site_id: d.site_id,
    settings,
    secrets,
    scope: { include: lines(d.include), exclude: lines(d.exclude) },
    budget: {
      max_concurrency: num(d.budget.max_concurrency),
      requests_per_second: num(d.budget.requests_per_second),
      bytes_per_second: num(d.budget.bytes_per_second),
      statement_timeout_ms: num(d.budget.statement_timeout_ms),
    },
    read_mode: d.read_mode,
    schedule: d.schedule,
    quiet_hours: d.quiet.map((q) => ({ days: q.days, start: q.start, end: q.end, time_zone: q.time_zone })),
    version: d.version,
  };
}

/**
 * A stored credential belongs to the place it was given for. When a setting that binds it changes, the server asks for
 * the credential again (`credential_required`); the form says so before saving.
 */
export function bindingChanged(d: Draft, desc: Schemas["Descriptor"] | undefined): boolean {
  if (!d.stored) return false;
  return (desc?.settings ?? []).some((s) => s.binds && (d.settings[s.key] ?? "") !== (d.stored?.[s.key] ?? ""));
}

export interface DraftProblems {
  [field: string]: string;
}

/** Local checks so that obvious gaps are caught before a request; the server remains the authority. */
export function validateDraft(d: Draft, desc: Schemas["Descriptor"] | undefined, editing: boolean): { connect: DraftProblems; load: DraftProblems } {
  const connect: DraftProblems = {};
  const load: DraftProblems = {};
  if (!d.name.trim()) connect.name = "required";
  for (const s of desc?.settings ?? []) {
    if (s.secret) {
      const sd = d.secrets[s.key];
      const ok = sd?.mode === "keep" || (sd && sd.value.trim() !== "") || (!s.required);
      if (s.required && !ok && !(editing && sd?.mode === "keep")) connect[`secret:${s.key}`] = "required";
    } else if (s.required && !s.default && !(d.settings[s.key] ?? "").trim()) connect[`setting:${s.key}`] = "required";
  }
  if (editing && bindingChanged(d, desc)) {
    for (const s of desc?.settings ?? []) {
      if (s.secret && d.secrets[s.key]?.mode === "keep") connect[`secret:${s.key}`] = "binds";
    }
  }
  for (const [k, v] of Object.entries(d.secrets)) {
    if (v.mode === "ref" && v.value.trim() && !/^(env:|file:)/.test(v.value.trim())) connect[`secret:${k}`] = "reference";
  }
  for (const [i, q] of d.quiet.entries()) {
    if (!q.time_zone.trim()) load[`quiet:${i}`] = "zone";
  }
  return { connect, load };
}
