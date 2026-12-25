import { Link } from "react-router-dom";
import { Time } from "@/components/data";
import { Badge } from "@/components/ui";
import { countdown, type Case } from "@/lib/cases";
import { useNow } from "@/lib/useNow";
import { t, type MessageKey } from "@/i18n";

export const severities = ["critical", "high", "medium", "low"] as const;
export const caseStates = ["open", "taken", "fixed", "verified", "accepted", "closed"] as const;
export const caseKinds = ["exposure", "access_change", "ownership", "coverage", "change", "blocked", "incident", "other"] as const;

export function severityTone(s: string): "bad" | "caution" | "neutral" {
  return s === "critical" || s === "high" ? "bad" : s === "medium" ? "caution" : "neutral";
}
export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge tone={severityTone(severity)}>{t(`severity.${severity as "high"}`)}</Badge>;
}
export function caseStateTone(s: string): "good" | "info" | "caution" | "neutral" {
  return s === "verified" ? "good" : s === "open" ? "info" : s === "taken" || s === "fixed" || s === "accepted" ? "caution" : "neutral";
}
export function CaseStateBadge({ state }: { state: string }) {
  return <Badge tone={caseStateTone(state)}>{t(`cs.state.${state as "open"}`)}</Badge>;
}

/** A deadline: the time in the viewer's zone (UTC in the tooltip), then the countdown in words. */
export function Deadline({ value, label }: { value?: string | null; label?: string }) {
  const now = useNow();
  if (!value) return <span className="text-muted-foreground">{t("time.never")}</span>;
  const c = countdown(value, now);
  return (
    <span className="grid">
      {label ? <span className="sr-only">{label}: </span> : null}
      <Time value={value} />
      {c ? <span className={c.late ? "text-data font-medium text-destructive" : "text-data text-muted-foreground"}>{c.text}</span> : null}
    </span>
  );
}

export function roleWord(role: string | undefined): string {
  if (!role) return "";
  const k = `cs.role.${role}` as MessageKey;
  return t(k) === k ? role : t(k);
}

export function CaseLink({ c }: { c: Pick<Case, "id" | "name" | "title"> }) {
  return (
    <Link to={`/cases/${c.id}`} className="font-medium text-primary underline-offset-2 hover:underline">
      {c.name} {c.title}
    </Link>
  );
}
