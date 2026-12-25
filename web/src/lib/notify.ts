// Pure logic of the notification screens: what a channel needs, how the form becomes the request, and what a channel's
// status says. Secrets live only in the form while it is open and are never read back from the server.
import type { Schemas } from "./api";
import { t, type MessageKey } from "@/i18n";

export type ChannelKind = "smtp" | "webhook" | "slack" | "teams" | "pagerduty";
export const channelKinds: ChannelKind[] = ["smtp", "webhook", "slack", "teams", "pagerduty"];
export type ChannelInput = Schemas["ChannelInput"];

/** Slack, Teams and PagerDuty are shared rooms or services; mail and webhooks can also be personal. */
export const canBePersonal = (k: ChannelKind): boolean => k === "smtp" || k === "webhook";

/** The name of the one secret each kind needs, and whether datactl makes one when it is left out. */
export const secretOf: Record<ChannelKind, { key: string; made: boolean; required: boolean }> = {
  smtp: { key: "password", made: false, required: false },
  webhook: { key: "signing", made: true, required: false },
  slack: { key: "url", made: false, required: true },
  teams: { key: "url", made: false, required: true },
  pagerduty: { key: "routing_key", made: false, required: true },
};

export interface ChannelForm {
  kind: ChannelKind;
  name: string;
  scope: "personal" | "shared";
  host: string;
  port: string;
  security: "tls" | "starttls" | "none";
  username: string;
  from: string;
  fromName: string;
  to: string;
  url: string;
  caPem: string;
  allowCleartext: boolean;
  allowPrivate: boolean;
  secret: string;
  /** The secret is a reference to a file or variable of the server, not a value. */
  secretRef: boolean;
}

export const emptyForm = (kind: ChannelKind = "smtp"): ChannelForm => ({
  kind,
  name: "",
  scope: canBePersonal(kind) ? "personal" : "shared",
  host: "",
  port: "",
  security: "starttls",
  username: "",
  from: "",
  fromName: "",
  to: "",
  url: "",
  caPem: "",
  allowCleartext: false,
  allowPrivate: false,
  secret: "",
  secretRef: false,
});

export const defaultPort = (security: ChannelForm["security"]): number => (security === "tls" ? 465 : security === "starttls" ? 587 : 25);

export function formOf(c: Schemas["NotifyChannel"]): ChannelForm {
  const s = c.settings;
  return {
    ...emptyForm(c.kind),
    name: c.name,
    scope: c.scope,
    host: s.host ?? "",
    port: s.port ? String(s.port) : "",
    security: (s.security || "starttls") as ChannelForm["security"],
    username: s.username ?? "",
    from: s.from ?? "",
    fromName: s.from_name ?? "",
    to: (s.to ?? []).join(", "),
    url: s.url ?? "",
    caPem: s.ca_pem ?? "",
    allowCleartext: !!s.allow_cleartext,
    allowPrivate: !!s.allow_private,
  };
}

export const addresses = (s: string): string[] => s.split(/[\s,;]+/).filter(Boolean);
export const isAscii = (s: string): boolean => /^[\x20-\x7e]*$/.test(s);

/** The fields that are wrong, by name, with the catalogue key of the message. Empty when the form can be sent. */
/** Settings that a stored credential belongs to. When one changes, the server wants the credential again (credential_required). */
export const bindingFields = ["host", "port", "security", "url", "caPem"] as const;
export function bindingChanged(f: ChannelForm, original: ChannelForm): boolean {
  return bindingFields.some((k) => f[k] !== original[k]);
}

export function problems(f: ChannelForm, creating: boolean, original?: ChannelForm, hasSecret = false): Record<string, MessageKey> {
  const p: Record<string, MessageKey> = {};
  if (f.secretRef && f.secret.trim() && !/^(env:|file:)/.test(f.secret.trim())) p.secret = "nc.err.ref";
  // The stored password belongs to the old address, so the person has to give it again before the change is accepted.
  if (!creating && original && hasSecret && f.kind !== "webhook" && bindingChanged(f, original) && !f.secret.trim()) p.secret = "nc.err.binds";
  if (creating && !f.name.trim()) p.name = "nc.err.name";
  if (f.kind === "smtp") {
    if (!f.host.trim()) p.host = "nc.err.host";
    if (f.port && !(Number(f.port) >= 1 && Number(f.port) <= 65535)) p.port = "nc.err.port";
    if (!f.from.trim() || !isAscii(f.from) || !f.from.includes("@")) p.from = "nc.err.from";
    if (f.scope === "shared" && !addresses(f.to).length) p.to = "nc.err.to";
    if (f.security === "none" && !f.allowCleartext) p.security = "nc.err.cleartext";
    if (f.security === "none" && (f.username.trim() || f.secret)) p.security = "nc.err.cleartextLogin";
    if (f.scope === "shared" && !addresses(f.to).every(isAscii)) p.to = "nc.err.ascii";
  }
  if (f.kind === "webhook" || f.kind === "pagerduty") {
    const needs = f.kind === "webhook";
    if (needs && !/^https?:\/\//.test(f.url.trim())) p.url = "nc.err.url";
    if (!needs && f.url.trim() && !/^https?:\/\//.test(f.url.trim())) p.url = "nc.err.url";
    if (f.url.trim().startsWith("http://") && !f.allowCleartext) p.url = "nc.err.http";
  }
  if (creating && secretOf[f.kind].required && !f.secret.trim()) p.secret = "nc.err.secret";
  return p;
}

/**
 * The request for the server. A secret that was left empty is not sent. A retarget that changes where the channel connects
 * needs the secret typed again, or the server answers credential_required (problems() says so first); a change that does
 * not touch the address keeps the stored one. A new webhook without a signing secret gets one made by datactl.
 */
export function toRequest(f: ChannelForm): ChannelInput {
  const settings: Schemas["NotifySettings"] = {};
  if (f.kind === "smtp") {
    settings.host = f.host.trim();
    settings.port = f.port ? Number(f.port) : defaultPort(f.security);
    settings.security = f.security;
    if (f.username.trim()) settings.username = f.username.trim();
    settings.from = f.from.trim();
    if (f.fromName.trim()) settings.from_name = f.fromName.trim();
    if (f.scope === "shared") settings.to = addresses(f.to);
  } else if ((f.kind === "webhook" || f.kind === "pagerduty") && f.url.trim()) {
    settings.url = f.url.trim();
  }
  if (f.caPem.trim()) settings.ca_pem = f.caPem.trim();
  if (f.allowCleartext) settings.allow_cleartext = true;
  if (f.allowPrivate) settings.allow_private = true;
  const secrets: Record<string, string> = {};
  if (f.secret.trim()) secrets[secretOf[f.kind].key] = f.secret.trim();
  return { kind: f.kind, name: f.name.trim(), scope: canBePersonal(f.kind) ? f.scope : "shared", settings, ...(Object.keys(secrets).length ? { secrets } : {}) };
}

export type Status = Schemas["NotifyChannel"]["status"];
export function statusTone(s: string): "good" | "caution" | "bad" | "neutral" | "info" {
  return s === "ok" ? "good" : s === "degraded" ? "caution" : s === "failing" ? "bad" : s === "untested" ? "info" : "neutral";
}
export const statusWords = (s: string): string => t(`nc.status.${s}` as MessageKey);

/** A failing channel needs a person: it is failing, or it has failed since it last worked. */
export function needsAttention(c: { status: string; last_failure_at?: string; last_success_at?: string }): boolean {
  if (c.status === "failing" || c.status === "degraded") return true;
  return !!c.last_failure_at && (!c.last_success_at || c.last_failure_at > c.last_success_at) && c.status !== "disabled";
}

/** The code the person typed: six digits, spaces and a dash allowed while typing. */
export function cleanCode(s: string): string {
  return s.replace(/[\s-]/g, "");
}
export const codeOk = (s: string): boolean => /^\d{6}$/.test(cleanCode(s));
