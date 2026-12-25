// The policy document (datactl.policy/v1) as plain data, so the rule builder can
// edit it and the text view can show it. The server stays the authority: it
// parses and analyses every document. This module keeps the same keys and the
// same order as the server's canonical form, so that text -> builder -> text
// gives the same document.
import { parse, stringify } from "yaml";

export const SCHEMA = "datactl.policy/v1";

export type Scalar = string | number | boolean;
export type Value = Scalar | Scalar[];

export type Cond = { all: Cond[] } | { any: Cond[] } | { not: Cond } | { fact: string; op: string; value?: Value };

export interface Obligation {
  type: string;
  allow_fields?: string[];
  classes?: string[];
  strategy?: string;
  params?: Record<string, string>;
}

export interface Rule {
  id: string;
  title?: string;
  tier?: string;
  mode?: string;
  effect: string;
  match?: Cond;
  obligations?: Obligation[];
  on_unknown?: string;
  valid_from?: string;
  valid_until?: string;
  exception?: { approval_ref?: string; ends_at?: string; overrides?: string[]; approved_by?: string; note?: string };
  exceptable?: boolean;
  code?: string;
  reason?: string;
  alternative?: string;
  owner?: string;
}

export interface PolicyDoc {
  schema: string;
  id: string;
  title?: string;
  revision?: number;
  timezone?: string;
  mode?: string;
  decision_ttl?: string;
  bundle?: { max_age?: string; on_stale?: string; on_expired?: string };
  sets?: { destinations?: Record<string, string[]>; classes?: Record<string, string[]>; groups?: Record<string, string[]> };
  rules: Rule[];
}

export const tiers = ["guardrail", "exception", "standard", "default"] as const;
export const effects = ["allow", "deny", "hold", "quarantine", "require_justification"] as const;
export const modes = ["enforce", "coach", "observe"] as const;
export const obligationTypes = ["minimize", "redact", "tokenize", "local_only", "notify", "coach", "log_reason"] as const;
export const strategies = ["remove", "mask", "label"] as const;
export const reasonCodes = [
  "allowed_by_rule",
  "approval_invalid",
  "approval_required",
  "approved_exception",
  "content_oversized",
  "content_uninspectable",
  "delegation_expired",
  "delegation_mismatch",
  "delegation_missing",
  "delegation_revoked",
  "denied_by_rule",
  "destination_unapproved",
  "evidence_unavailable",
  "guardrail",
  "justification_required",
  "no_matching_rule",
  "observed_only",
  "policy_missing",
  "policy_stale",
  "resource_mismatch",
  "restricted_class",
  "tenant_mismatch",
  "unknown_fact",
] as const;

export type FactType = "enum" | "string" | "tier" | "number" | "time" | "boolean" | "set";

/** Operators per fact type, as the server accepts them. */
export function opsFor(type: string): string[] {
  switch (type) {
    case "enum":
    case "string":
      return ["eq", "ne", "in", "not_in", "is_known", "is_unknown"];
    case "tier":
    case "number":
    case "time":
      return ["eq", "ne", "in", "not_in", "lt", "lte", "gt", "gte", "between", "is_known", "is_unknown"];
    case "boolean":
      return ["eq", "ne", "is_known", "is_unknown"];
    case "set":
      return ["has_any", "has_all", "has_none", "subset_of", "is_empty", "not_empty", "is_known", "is_unknown"];
    default:
      return ["eq", "ne", "in", "not_in", "lt", "lte", "gt", "gte", "between", "has_any", "has_all", "has_none", "subset_of", "is_empty", "not_empty", "is_known", "is_unknown"];
  }
}
export const valuelessOps = ["is_empty", "not_empty", "is_known", "is_unknown"];
export const listOps = ["in", "not_in", "has_any", "has_all", "has_none", "subset_of"];

const ruleKeys = ["id", "title", "tier", "mode", "effect", "match", "obligations", "on_unknown", "valid_from", "valid_until", "exception", "exceptable", "code", "reason", "alternative", "owner"] as const;
const docKeys = ["schema", "id", "title", "revision", "timezone", "mode", "decision_ttl", "bundle", "sets", "rules"] as const;

const isEmpty = (v: unknown) => v === undefined || v === null || v === "" || (Array.isArray(v) && v.length === 0);

function ordered<T extends object>(o: T, keys: readonly string[], fix?: (k: string, v: unknown) => unknown): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const src = o as Record<string, unknown>;
  for (const k of keys) {
    let v = src[k];
    if (fix) v = fix(k, v);
    if (k === "exceptable" ? v === undefined || v === false : isEmpty(v)) continue;
    out[k] = v;
  }
  // Unknown keys are kept at the end so the server can report them rather than the console hiding them.
  for (const k of Object.keys(src)) if (!keys.includes(k) && !isEmpty(src[k])) out[k] = src[k];
  return out;
}

function cond(c: Cond): unknown {
  if ("all" in c) return { all: c.all.map(cond) };
  if ("any" in c) return { any: c.any.map(cond) };
  if ("not" in c) return { not: cond(c.not) };
  const out: Record<string, unknown> = { fact: c.fact, op: c.op };
  if (c.value !== undefined) out.value = c.value;
  return out;
}

/** The document as plain data in canonical key order, with empty optional fields left out. */
export function normalise(doc: PolicyDoc): Record<string, unknown> {
  return ordered(doc, docKeys, (k, v) => {
    if (k === "rules") return (doc.rules ?? []).map((r) => ordered(r, ruleKeys, ruleFix));
    if (k === "bundle" && v) return ordered(v as object, ["max_age", "on_stale", "on_expired"]);
    if (k === "sets" && v) {
      const s = v as NonNullable<PolicyDoc["sets"]>;
      const out: Record<string, unknown> = {};
      for (const g of ["destinations", "classes", "groups"] as const) if (s[g] && Object.keys(s[g] as object).length) out[g] = s[g];
      return Object.keys(out).length ? out : undefined;
    }
    return v;
  });
}

function ruleFix(k: string, v: unknown): unknown {
  if (k === "match" && v) return cond(v as Cond);
  if (k === "obligations" && Array.isArray(v)) {
    // An empty allow_fields list is meaningful: a minimize step that keeps nothing.
    return (v as Obligation[]).map((o) => {
      const out = ordered(o, ["type", "allow_fields", "classes", "strategy", "params"]);
      if (o.type === "minimize" && Array.isArray(o.allow_fields) && o.allow_fields.length === 0) {
        return { type: o.type, allow_fields: [], ...Object.fromEntries(Object.entries(out).filter(([kk]) => kk !== "type")) };
      }
      return out;
    });
  }
  if (k === "exception" && v) {
    const o = ordered(v as object, ["approval_ref", "ends_at", "overrides", "approved_by", "note"]);
    return Object.keys(o).length ? o : undefined;
  }
  return v;
}

export function stringifyDoc(doc: PolicyDoc): string {
  return stringify(normalise(doc), { lineWidth: 0, indent: 2, defaultStringType: "PLAIN", defaultKeyType: "PLAIN", flowCollectionPadding: false });
}

export class DocError extends Error {}

/** Reads YAML or JSON into the document shape. Only structure is checked here; the server checks the rest. */
export function parseDoc(text: string): PolicyDoc {
  let raw: unknown;
  try {
    raw = parse(text, { strict: true, uniqueKeys: true, schema: "core" });
  } catch (e) {
    throw new DocError(e instanceof Error ? e.message.split("\n")[0] : "The text is not valid YAML.");
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new DocError("The policy must be a mapping with schema, id and rules.");
  const d = raw as Record<string, unknown>;
  return { ...d, schema: typeof d.schema === "string" ? d.schema : SCHEMA, id: String(d.id ?? ""), rules: Array.isArray(d.rules) ? (d.rules as Rule[]) : [] } as PolicyDoc;
}

export function emptyDoc(id = "", title = ""): PolicyDoc {
  return { schema: SCHEMA, id, title, revision: 1, rules: [] };
}

export function newRule(existing: Rule[]): Rule {
  let n = existing.length + 1;
  while (existing.some((r) => r.id === `rule-${n}`)) n++;
  return { id: `rule-${n}`, title: "", tier: "standard", effect: "deny", match: { all: [{ fact: "action", op: "eq", value: "model.submit" }] } };
}

export function newTest(fact = "action"): Cond {
  return { fact, op: "eq", value: "" };
}

/** The text a person would type, cut to a slug for the policy document id. */
export function slugify(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
}

export function sameDoc(a: PolicyDoc, b: PolicyDoc): boolean {
  return JSON.stringify(normalise(a)) === JSON.stringify(normalise(b));
}

export function condCount(c?: Cond): number {
  if (!c) return 0;
  if ("all" in c) return c.all.reduce((n, x) => n + condCount(x), 0);
  if ("any" in c) return c.any.reduce((n, x) => n + condCount(x), 0);
  if ("not" in c) return condCount(c.not);
  return 1;
}
