import { t } from "@/i18n";
import { Badge } from "./ui";

/**
 * What a list of accounts cannot show by name. A group or role whose members datactl cannot see stands for everybody in
 * it, and is never shown like an empty one. An account of another organisation says so.
 */
export function PrincipalMarks({ p, explain }: { p: { members?: string | null; outside?: boolean | null; members_unknown?: boolean | null }; explain?: boolean }) {
  const unknown = p.members_unknown || p.members === "unknown";
  if (!unknown && !p.outside) return null;
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5 align-middle">
      {unknown ? <Badge tone="bad">{t("pm.unknown")}</Badge> : null}
      {p.outside ? <Badge tone="caution">{t("pm.outside")}</Badge> : null}
      {explain && unknown ? <span className="block w-full text-data text-muted-foreground">{t("pm.unknownHelp")}</span> : null}
    </span>
  );
}
