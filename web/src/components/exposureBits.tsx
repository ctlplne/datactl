import { Badge } from "@/components/ui";
import type { Schemas } from "@/lib/api";
import { t, tn } from "@/i18n";

type Item = Schemas["ExposureItem"];

export function WhoChips({ item }: { item: Item }) {
  return (
    <span className="flex flex-wrap items-center gap-1">
      {item.public ? <Badge tone="bad">{t("xp.public")}</Badge> : null}
      {item.everybody ? <Badge tone="bad">{t("xp.everybody")}</Badge> : null}
      {item.outside ? <Badge tone="caution">{tn("xp.outside", item.outside)}</Badge> : null}
      <span className="text-caption text-muted-foreground">{tn("xp.readers", item.readers)}</span>
    </span>
  );
}

export function Score({ item }: { item: Pick<Item, "score" | "known_score" | "uncertain"> }) {
  return (
    <span className="grid gap-0.5">
      <span className="text-title font-semibold tabular-nums">{item.score}</span>
      {item.uncertain ? <Badge tone="caution">{t("xp.uncertain")}</Badge> : null}
      {item.known_score !== item.score ? <span className="text-caption text-muted-foreground">{t("xp.atLeast", { n: item.known_score })}</span> : null}
    </span>
  );
}
