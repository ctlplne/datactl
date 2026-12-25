// Pure logic of the case screens: deadlines in words, plan sentences, the one thing to do next, and what each refusal
// of the server means. Kept apart from the components so that the rules can be tested without a browser.
import type { Schemas } from "./api";
import { t, tn, type MessageKey } from "@/i18n";

export type Case = Schemas["Case"];
export type CasePlan = Schemas["CasePlan"];

/** How long a span is, in the two largest units that matter: "2 days and 3 hours", "45 minutes". */
export function spanWords(ms: number): string {
  const min = Math.max(0, Math.round(ms / 60_000));
  if (min < 1) return t("cd.lessThanMinute");
  if (min < 60) return tn("cd.minutes", min);
  const hours = Math.floor(min / 60);
  if (min < 6 * 60) {
    const rest = min % 60;
    return rest ? t("cd.and", { a: tn("cd.hours", hours), b: tn("cd.minutes", rest) }) : tn("cd.hours", hours);
  }
  if (hours < 48) return tn("cd.hours", hours);
  const days = Math.floor(hours / 24);
  const rest = hours % 24;
  if (days < 7 && rest) return t("cd.and", { a: tn("cd.days", days), b: tn("cd.hours", rest) });
  return tn("cd.days", days);
}

/** A deadline as a countdown: "in 2 hours", "3 days ago". Pure given now. */
export function countdown(iso: string | undefined | null, now: number = Date.now()): { text: string; late: boolean } | null {
  if (!iso) return null;
  const diff = new Date(iso).getTime() - now;
  if (Number.isNaN(diff)) return null;
  const words = spanWords(Math.abs(diff));
  return diff >= 0 ? { text: t("cd.in", { span: words }), late: false } : { text: t("cd.ago", { span: words }), late: true };
}

/** A deadline in a given zone, for the plan's own time zone and for tests. */
export function inZone(iso: string, zone: string): string {
  return new Intl.DateTimeFormat("en-GB", { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", timeZone: zone, timeZoneName: "short" }).format(new Date(iso));
}

export function validZone(z: string): boolean {
  if (!z.trim()) return false;
  try {
    new Intl.DateTimeFormat(undefined, { timeZone: z.trim() });
    return true;
  } catch {
    return false;
  }
}

/** Minutes as the unit people think in: "2 days", "30 minutes". */
export function minutesWords(minutes: number): string {
  if (minutes % 1440 === 0) return tn("cd.days", minutes / 1440);
  if (minutes % 60 === 0) return tn("cd.hours", minutes / 60);
  return tn("cd.minutes", minutes);
}

const roleKey = (w: string): MessageKey => (["owner", "deputy", "custodian", "responder", "managers"].includes(w) ? (`cp.who.${w}` as MessageKey) : "cp.who.person");

/** The people a step asks, in words. A person's identifier is shown as a person, never as a bare id. */
export function whoWords(who: string[], names: Record<string, string> = {}): string {
  const parts = who.map((w) => (roleKey(w) === "cp.who.person" ? (names[w] ?? t("cp.who.person")) : t(roleKey(w))));
  return parts.length <= 1 ? (parts[0] ?? "") : t("cd.and", { a: parts.slice(0, -1).join(", "), b: parts[parts.length - 1] });
}

const weekday = ["", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
export function daysWords(days: number[]): string {
  const d = [...new Set(days)].sort((a, b) => a - b);
  if (d.length === 7) return t("cp.everyDay");
  const runs: number[][] = [];
  for (const x of d) {
    const last = runs[runs.length - 1];
    if (last && last[last.length - 1] === x - 1) last.push(x);
    else runs.push([x]);
  }
  return runs.map((r) => (r.length > 2 ? t("cp.dayRange", { from: weekday[r[0]], to: weekday[r[r.length - 1]] }) : r.map((x) => weekday[x]).join(", "))).join(", ");
}

/** One sentence per step, then one for the deadline. */
export function planSentences(plan: CasePlan, names: Record<string, string> = {}): string[] {
  const out: string[] = [];
  plan.steps.forEach((s, i) => {
    const last = i === plan.steps.length - 1;
    const channels = t(`cp.channels.${s.channels}` as MessageKey);
    out.push(
      t(last ? "cp.step.last" : "cp.step", {
        n: i + 1,
        who: whoWords(s.who, names),
        channels,
        span: minutesWords(s.minutes),
        next: i + 2,
      }),
    );
  });
  out.push(t("cp.fix", { span: plan.fix_hours % 24 === 0 ? tn("cd.days", plan.fix_hours / 24) : tn("cd.hours", plan.fix_hours) }));
  if (plan.calendar) {
    out.push(
      t("cp.calendar", { days: daysWords(plan.calendar.days), from: plan.calendar.from, to: plan.calendar.to, zone: plan.calendar.time_zone }) +
        (plan.calendar.holidays.length ? " " + tn("cp.holidays", plan.calendar.holidays.length) : ""),
    );
  } else out.push(t("cp.noCalendar"));
  return out;
}

/** What a new plan takes away from people. The server starts such a plan a day later; this mirrors its comparison so that the console can say so before saving. */
export function lessTime(next: CasePlan, old: CasePlan): string[] {
  const out: string[] = [];
  if (next.fix_hours < old.fix_hours) out.push(t("cp.less.fix", { to: next.fix_hours, from: old.fix_hours }));
  for (let i = 0; i < Math.min(next.steps.length, old.steps.length); i++) {
    if (next.steps[i].minutes < old.steps[i].minutes) out.push(t("cp.less.step", { n: i + 1, to: minutesWords(next.steps[i].minutes), from: minutesWords(old.steps[i].minutes) }));
  }
  if (!next.calendar && old.calendar) out.push(t("cp.less.calendar"));
  return out;
}

/** The server's refusals for cases, each with what to do. */
export const caseRefusals = ["already_taken", "still_there", "own_work", "personal_answer", "wrong_state", "forbidden"] as const;
export type CaseRefusal = (typeof caseRefusals)[number];
export function refusalOf(code: string): CaseRefusal | null {
  return (caseRefusals as readonly string[]).includes(code) ? (code as CaseRefusal) : null;
}
/** A refusal that is only true until the person looks at the case again. */
export const staleRefusals: CaseRefusal[] = ["already_taken", "wrong_state"];

export type NextKind = "decide_exception" | "take" | "propose_repair" | "fixed" | "look_again" | "close" | "second_person" | "wait_exception" | "wait" | "none";
export interface Next {
  kind: NextKind;
  /** Where the one thing to do leads when it is a link rather than a dialog. */
  to?: string;
}

/**
 * Where a repair starts. A case about one access leads to its explanation; a case that a rule found names objects, and the
 * list of who can reach the first one leads to the explanation of each account.
 */
export function repairLink(c: Case): string | null {
  if (c.goal) return `/explore/objects/${c.goal.object_id}/access/${encodeURIComponent(c.goal.principal_id)}?action=${c.goal.action || "read"}`;
  if (c.kind !== "exposure" && c.kind !== "access_change") return null;
  const obj = c.facts.examples?.find((x) => x.type === "object");
  if (!obj) return null;
  return c.facts.principal_id ? `/explore/objects/${obj.id}/access/${encodeURIComponent(c.facts.principal_id)}?action=read` : `/explore/objects/${obj.id}?tab=access`;
}

/**
 * The one thing this person should do next. It follows the case's state and the viewer's relation to it, and never
 * promises more than the server allows: "fixed" and "taken" change nothing about the problem.
 */
export function nextStep(c: Case, me: { name: string }, can: (p: string) => boolean): Next {
  const open = ["open", "taken", "fixed"].includes(c.state);
  if (!open) return { kind: c.state === "accepted" ? "wait" : "none" };
  if (c.exception && !c.exception.approved_by) {
    if (can("changes.approve") && c.exception.asked_by !== me.name) return { kind: "decide_exception" };
    return { kind: "wait_exception" };
  }
  if (c.state === "open") return c.can_take ? { kind: "take" } : { kind: "wait" };
  const mineTaken = c.taken_by === me.name;
  if (c.state === "taken") {
    if (!mineTaken && !c.mine) return { kind: c.can_take ? "take" : "wait" };
    const repair = repairLink(c);
    if (repair && c.present) return { kind: "propose_repair", to: repair };
    return { kind: "fixed" };
  }
  // fixed
  if (c.checkable) return { kind: "look_again" };
  const urgent = c.severity === "critical" || c.severity === "high";
  if (urgent && c.fixed_by === me.name) return { kind: "second_person" };
  return { kind: "close" };
}

/** The label that every delivery state carries. "Accepted" says only that the transport took it. */
export const deliveryStates = ["queued", "accepted", "delivered", "read", "failed", "expired"] as const;
export type DeliveryState = (typeof deliveryStates)[number];
export function deliveryTone(s: string): "neutral" | "good" | "caution" | "bad" | "info" {
  switch (s) {
    case "read":
    case "delivered":
      return "good";
    case "accepted":
      return "caution"; // never green: the person may not have it
    case "failed":
      return "bad";
    case "queued":
      return "info";
    default:
      return "neutral";
  }
}
export function deliveryWords(s: string): string {
  return deliveryStates.includes(s as DeliveryState) ? t(`dl.state.${s as DeliveryState}`) : s;
}
export function deliveryMeaning(s: string): string {
  return deliveryStates.includes(s as DeliveryState) ? t(`dl.meaning.${s as DeliveryState}`) : "";
}

/** The known reasons for a failed delivery, from the operator guide. Unknown codes are shown as they are. */
export function problemWords(code: string | undefined): string {
  if (!code) return "";
  const k = `dl.err.${code}` as MessageKey;
  return t(k) === k ? code : t(k);
}

/** An address of the console that came from the server. Only paths inside the console are followed. */
export function safeLink(link: string | undefined): string | null {
  if (!link || !link.startsWith("/") || link.startsWith("//") || link.includes("\\")) return null;
  return link;
}

export interface StepDraft {
  who: string[];
  minutes: string;
  channels: "all" | "other" | "inbox";
}
export interface PlanDraft {
  steps: StepDraft[];
  fix: string;
  calendar: boolean;
  zone: string;
  days: number[];
  from: string;
  to: string;
  holidays: string;
}

export function toDraft(plan: CasePlan): PlanDraft {
  return {
    steps: plan.steps.map((s) => ({ who: [...s.who], minutes: String(s.minutes), channels: s.channels })),
    fix: String(plan.fix_hours),
    calendar: !!plan.calendar,
    zone: plan.calendar?.time_zone ?? viewerZoneName(),
    days: plan.calendar ? [...plan.calendar.days] : [1, 2, 3, 4, 5],
    from: plan.calendar?.from ?? "09:00",
    to: plan.calendar?.to ?? "17:00",
    holidays: plan.calendar?.holidays.join(", ") ?? "",
  };
}

function viewerZoneName(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

const hhmm = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
const isoDay = /^\d{4}-\d{2}-\d{2}$/;

/** Checks a draft the way the server will, so that a mistake is shown at the field before anything is sent. */
export function fromDraft(d: PlanDraft): { plan?: CasePlan; errors: MessageKey[] } {
  const errors: MessageKey[] = [];
  if (d.steps.length > 10) errors.push("csr.plan.tooMany");
  const steps = d.steps.map((s) => {
    const minutes = Number(s.minutes);
    if (!s.who.length && !errors.includes("csr.plan.needWho")) errors.push("csr.plan.needWho");
    if (!(Number.isInteger(minutes) && minutes >= 1 && minutes <= 43200) && !errors.includes("csr.plan.badMinutes")) errors.push("csr.plan.badMinutes");
    return { who: s.who, minutes, channels: s.channels };
  });
  if (!steps.length) errors.push("csr.plan.needWho");
  const fix = Number(d.fix);
  if (!(Number.isInteger(fix) && fix >= 1 && fix <= 8760)) errors.push("csr.plan.badFix");
  let calendar: CasePlan["calendar"];
  if (d.calendar) {
    if (!validZone(d.zone)) errors.push("csr.plan.invalidZone");
    if (!hhmm.test(d.from) || !hhmm.test(d.to)) errors.push("csr.plan.invalidTime");
    if (!d.days.length) errors.push("csr.plan.needDay");
    const holidays = d.holidays.split(/[\s,]+/).filter(Boolean);
    if (holidays.some((h) => !isoDay.test(h))) errors.push("csr.plan.invalidHoliday");
    calendar = { time_zone: d.zone.trim(), days: [...d.days].sort((a, b) => a - b), from: d.from, to: d.to, holidays };
  }
  if (errors.length) return { errors };
  return { plan: { steps, fix_hours: fix, ...(calendar ? { calendar } : {}) }, errors };
}
