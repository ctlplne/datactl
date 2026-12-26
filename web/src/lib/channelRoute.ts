// The settings of application, web and mail routes, between the form's text boxes and the server's structure.
import type { Schemas } from "./api";

export type ChannelSettings = Schemas["ChannelSettings"];
export interface ChannelDraft {
  maxInline: string;
  proxies: string;
  userHeader: string;
  addressHeader: string;
  groups: string;
  networks: string;
  clientNames: string;
  ownDomains: string;
  recipients: string;
  holdHours: string;
  maxRecipients: string;
  maxMessage: string;
  rate: string;
}

const lines = (s: string): string[] => s.split("\n").map((x) => x.trim()).filter(Boolean);
const pairs = (s: string): [string, string][] => lines(s).map((l) => { const i = l.indexOf("="); return i < 0 ? [l, ""] : [l.slice(0, i).trim(), l.slice(i + 1).trim()]; });
const num = (s: string): number | undefined => (s.trim() ? Number(s) : undefined);

export function channelDraft(c?: ChannelSettings): ChannelDraft {
  return {
    maxInline: c?.max_inline_bytes ? String(c.max_inline_bytes) : "",
    proxies: (c?.trusted_proxies ?? []).join("\n"),
    userHeader: c?.user_header ?? "",
    addressHeader: c?.address_header ?? "",
    groups: Object.entries(c?.groups ?? {}).map(([k, v]) => `${k} = ${(v ?? []).join(", ")}`).join("\n"),
    networks: (c?.networks ?? []).join("\n"),
    clientNames: (c?.client_names ?? []).join("\n"),
    ownDomains: (c?.own_domains ?? []).join("\n"),
    recipients: Object.entries(c?.recipients ?? {}).map(([k, v]) => `${k} = ${v}`).join("\n"),
    holdHours: c?.hold_hours ? String(c.hold_hours) : "",
    maxRecipients: c?.max_recipients ? String(c.max_recipients) : "",
    maxMessage: c?.max_message_bytes ? String(c.max_message_bytes) : "",
    rate: c?.rate_per_minute ? String(c.rate_per_minute) : "",
  };
}

/** Only the fields that belong to the kind of route are sent. */
export function channelSettings(kind: string, d: ChannelDraft): ChannelSettings | undefined {
  const clean = (o: Record<string, unknown>) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && !(Array.isArray(v) && !v.length) && v !== "" && !(typeof v === "object" && v !== null && !Array.isArray(v) && !Object.keys(v).length))) as ChannelSettings;
  const groups = Object.fromEntries(pairs(d.groups).map(([k, v]) => [k, v.split(",").map((x) => x.trim()).filter(Boolean)]));
  if (kind === "app") return clean({ max_inline_bytes: num(d.maxInline) });
  if (kind === "icap") return clean({ trusted_proxies: lines(d.proxies), user_header: d.userHeader.trim(), address_header: d.addressHeader.trim(), groups });
  if (kind === "mail")
    return clean({
      networks: lines(d.networks),
      client_names: lines(d.clientNames),
      own_domains: lines(d.ownDomains),
      groups,
      recipients: Object.fromEntries(pairs(d.recipients)),
      hold_hours: num(d.holdHours),
      max_recipients: num(d.maxRecipients),
      max_message_bytes: num(d.maxMessage),
      rate_per_minute: num(d.rate),
    });
  return undefined;
}

/** Networks that look like a shared vendor range are worth a warning; the console cannot know, so any mail network gets it when very wide. */
export const wideNetwork = (networks: string): boolean => lines(networks).some((n) => { const m = /\/(\d+)$/.exec(n); return !!m && Number(m[1]) < (n.includes(":") ? 48 : 16); });
