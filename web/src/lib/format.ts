import { t, tn } from "@/i18n";

const zone = (): string | undefined => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone;
  } catch {
    return undefined;
  }
};

export function viewerZone(): string {
  return zone() ?? "UTC";
}

/** Native date inputs use wall time. Calendar days can have 23 or 25 hours. */
export function localDay(offset: number, now = new Date()): string {
  const d = new Date(now);
  d.setDate(d.getDate() + offset);
  return localMinute(d).slice(0, 10);
}

export function localMinute(d: Date): string {
  return new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

export function endOfLocalDay(day: string): string {
  return new Date(day + "T23:59:59").toISOString();
}

export function formatTime(iso: string | undefined | null, opt: { utc?: boolean; seconds?: boolean } = {}): string {
  if (!iso) return t("time.never");
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return t("time.unknown");
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: opt.seconds ? "2-digit" : undefined,
    timeZone: opt.utc ? "UTC" : undefined,
    timeZoneName: "short",
  }).format(d);
}

export function formatUtc(iso: string | undefined | null): string {
  return iso ? new Date(iso).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC") : "";
}

/** Relative age such as "5 minutes ago". Pure given now, so tests can pin it. */
export function relative(iso: string | undefined | null, now: number = Date.now()): string {
  if (!iso) return t("time.never");
  const diff = Math.round((new Date(iso).getTime() - now) / 1000);
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  const abs = Math.abs(diff);
  if (abs < 45) return t("time.justNow");
  if (abs < 3600) return rtf.format(Math.round(diff / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(diff / 3600), "hour");
  if (abs < 86400 * 45) return rtf.format(Math.round(diff / 86400), "day");
  return rtf.format(Math.round(diff / (86400 * 30)), "month");
}

export function formatBytes(n: number | undefined): string {
  if (n === undefined) return "";
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = -1;
  do {
    v /= 1024;
    i++;
  } while (v >= 1024 && i < units.length - 1);
  return `${v.toFixed(v >= 10 ? 0 : 1)} ${units[i]}`;
}

export function formatNumber(n: number | undefined): string {
  return n === undefined ? "" : n.toLocaleString();
}

export function formatPercent(x: number): string {
  return `${Math.round(x * 100)}%`;
}

export function duration(from: string | undefined, to: string | undefined): string {
  if (!from) return "";
  const s = Math.max(0, Math.round(((to ? new Date(to).getTime() : Date.now()) - new Date(from).getTime()) / 1000));
  if (s < 60) return tn("duration.seconds", s);
  if (s < 3600) return tn("duration.minutes", Math.round(s / 60));
  return tn("duration.hours", Math.round(s / 360) / 10);
}

/** "payment.pan" becomes "Payment: pan"; the taxonomy id stays visible next to it where it matters. */
export function className(id: string): string {
  const [family, ...rest] = id.split(".");
  if (!rest.length) return id;
  return `${family}: ${rest.join(" ").replaceAll("_", " ")}`;
}
